# VeriSubnet V8.0 -- 175-Rule Real-API Bittensor Subtensor Pallet, 5-Bit AST-Hazard-Free Provenance Engine & 1032-Finding Finney OASIS SARIF 2.1.0 CI Gate

VeriSubnet **v8.0.0** expands the live sealed Bittensor subnet security suite (`395/395` verbatim upstream files preserved bit-for-bit from LIVE `v7.0.0` Core commit `f25e28bf` and Pages/Deck commit `d5808626`, plus `1` backward-compatible additive upgrade to `action.yml`), introducing **25 strictly orthogonal 100% Real-API Bittensor Subtensor Pallet & SDK v9/v10 security rules (`VS-V80-001` .. `VS-V80-025`)** with **0 synthetic placeholder identifiers**, powered by a **Whole-Workspace 5-Bit AST-Hazard-Free Interprocedural Guard-Provenance Engine (`0x1f`, 8 concrete Python AST hazard detectors)**, semantic `--sarif-diff` PR regression gating, and **Real Finney Mainnet On-Chain Invariant Verification** anchored to BOTH pinned Finney snapshots (**T0 Block `#9,800,186` -> T1 Block `#9,803,883`**, `+3,697` blocks). Coverage advances from **150 to 175 strict OASIS SARIF v2.1.0 Code Scanning rules** and from **829 to 1032 Finney Mainnet findings (`+203` new real-state V8.0 findings: `745` CRITICAL, `271` HIGH, `16` MODERATE, `0` LOW; `SN61 RedTeam = 0` new V8.0 findings)**. Every rule enforces exact integer-rao, integer-bps, integer-wei, and Q64.64 `math.isqrt` accounting (`0` float rao math, `0 rao` guarded exposure, `0 rao` accounting drift, `0` socket/DNS imports, Day-1 `TMPDIR`/`TEMP`/`TMP` & `$0.00` paid-GPU environment locks, strict no-dup/no-NaN JSON parsing, and atomic `0o644` output writes) across five new real Bittensor Subtensor & SDK domains:

1. **Domain P (`REAL_API_DTAO_CLMM_LIQUIDITY`) -- Subtensor `pallet_swap` dTAO V3 CLMM & Alpha Burn (`VS-V80-001` .. `VS-V80-005`)**: Audits `Swap::add_liquidity`, `Swap::remove_liquidity`, `Swap::modify_position`, `Swap::toggle_user_liquidity`, `Swap::set_fee_rate`, `SubtensorModule::burn_alpha`, and `Swap::claim_protocol_fees` for inverted/unaligned ticks, IEEE-754 float `math.sqrt` vs exact Q64.64 `math.isqrt` ULP drift, zero withdrawal floors, LP-trap fee hikes, and unfinalized extrinsics.
2. **Domain Q (`REAL_API_CROWDLOAN_LEASE_GOVERNANCE`) -- Subtensor `pallet_crowdloan`, `AdminUtils`, `SafeMode` & `Triumvirate` (`VS-V80-006` .. `VS-V80-010`)**: Audits `Crowdloan::create`, `Crowdloan::contribute`, `Crowdloan::finalize`/`dissolve`/`refund`, `AdminUtils::sudo_set_*`, `SafeMode::enter`/`TxPause::pause`, and `Triumvirate::propose`/`SenateMembers::vote` for zero caps, premature settlement, unsafe tempo/immunity overrides, unbounded emergency pauses, and below-supermajority (`< 6667 bps`) quorum spoofing.
3. **Domain R (`REAL_API_MEVSHIELD_DRAND_COMMITMENTS`) -- Subtensor `MevShield`, `Drand`, `Commitments` & `Registry` (`VS-V80-011` .. `VS-V80-015`)**: Audits `MevShield::submit_encrypted`, `Drand::write_pulse`, `Commitments::set_commitment`, `Registry::set_identity`/`set_subnet_identity`, and `SubtensorModule::commit_crv3_mechanism_weights` for non-CSPRNG `random.*` nonces/salts, non-monotonic Drand quicknet rounds, oversized `> 128 B` commitments, cleartext `http://` identity URLs, and negative `mechid`.
4. **Domain S (`REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY`) -- Bittensor SDK v9/v10 `AsyncSubtensor`, `Synapse`, `Keypair` & `btcli` (`VS-V80-016` .. `VS-V80-020`)**: Audits `AsyncSubtensor`/`SubstrateInterface` cleartext `ws://` / `ssl=False` connections, unsafe `pickle.loads`/`yaml.load`/`eval`/`torch.load(weights_only=False)` Synapse deserialization RCE, unbounded `asyncio.gather` miner fan-out without `asyncio.Semaphore` & `wait_for`, hardcoded BIP-39 mnemonics / `//Alice` dev URIs in `Keypair.create_from_*`, and `btcli` `subprocess(..., shell=True)` injection / swallowed extrinsic exceptions.
5. **Domain T (`REAL_API_MULTISIG_BALANCES_EVM_V2`) -- Subtensor `Multisig`, `Balances`, `AlphaPrecompile (0x0808)`, ERC-20 Bridge & Pending Childkeys (`VS-V80-021` .. `VS-V80-025`)**: Audits `Multisig::as_multi` (`threshold < 2`, duplicate signatories, `max_weight=0`), `Balances::transfer_allow_death` (`500-rao` existential reap & nonce reset), `AlphaPrecompile (0x0808)` / `EVM::call` gas bounds, Subtoken ERC-20 `18`-dec wei <-> `9`-dec Alpha rao float `/ 1e18` scaling mismatch, and `set_pending_childkey_cooldown` (`< 7200` blocks / `> 1800 bps` cascade take).

## Companion Live Hackathon Assets

- **Canonical Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1> (LIVE `main` HEAD `d5808626` = `v7.0.0` Pages/Deck atop Core `f25e28bf` `150R/829F`; `v8.0.0` Core `175R/1032F` staged offline pending promotion)
- **Interactive Security Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Overlay Safety**: Zero file path collisions against live GitHub Pages/Deck or Demo Video companion assets (no `.github/`, `README.md`, `docs/`, `deck/`, `media/`, `scripts/`, or `tests/test_v70_pages_and_deck.py`).

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshots at Block `#9,800,186` (T0, via pinned `benchmarks/verisubnet_v28_finney_delta_mev_report.json`, SHA-256 `49f7e5fce23b8a75333a2719386e9d5f45a6bcd997f3420f7119cb36a45cf877`) and Block `#9,803,883` (T1, `benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`), spanning `+3,697` real Finney blocks across `16` flagship subnets and `128` active ecosystem subnets (`83 / 128` with `Nakamoto-50 == 1`).
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Runtime**: 100% pure Python 3 standard library (`0` third-party PyPI packages, `0` socket/DNS lookups, `0` GPU usage, `$0.00` cloud spend).

## Measured V8.0 Benchmark, Real Finney Invariants & 5-Bit AST-Hazard Provenance Summary

| Verification Surface | Metric | Measured Value |
| --- | --- | --- |
| V8.0 Core Report SHA-256 | `deterministic_core_sha256` | `80738e5f5caa1d2ca3989f96dca6d212d34380f80269a175c90b4989b0621b9a` |
| V8.0 Committed Report SHA-256 | `verisubnet_v80_175rule_real_api_report.json` | `f1dc5ed99ab4310829e8cb8a37d3d65d2c044a7b8e1bdf8c5a53f36921f34623` |
| V8.0 Finney 175-Rule SARIF SHA-256 | `verisubnet_v80_finney_175rule_code_scanning.sarif.json` | `687efad74c8964c24e3b3b803d49b3a9f798fcd80012856facde1b987b5751f4` |
| V8.0 Autofix SARIF / Patch SHA-256 | `autofix_175rule.sarif.json` / `subnet_autofix.patch` | `2cf328d37a7e5f80196ae19776ef30072c887c4ae154db44eb498e64c1f4d613` / `d3cbafcd4c7380edfc9f347b737567aa4a74d3cf05e9d0e74b5441883019d3cb` |
| Cumulative V8.0 Protocol Guard Suites | Attacks / Compliant / Distinct Exposures -> Guarded | `1600 / 1600` blocked (`10000 bps`, `100` distinct per-rule block reasons, `400 / 400` compliant, `0` FP, `25 / 25` distinct rule exposures) / `1122098.419741105 TAO` (`1122098419741105 rao`) -> `0 rao`, `0 rao` drift |
| Real Finney On-Chain Invariants (`#9,800,186 -> #9,803,883`) | New V8.0 / Cumulative 175-Rule Findings | `203` new V8.0 (`155` CRITICAL, `48` HIGH; `SN61 RedTeam = 0`) -> `1032` cumulative (`745` CRITICAL, `271` HIGH, `16` MODERATE, `0` LOW) |
| Real Finney Q64.64 `math.isqrt` vs Float64 Proof | Flagship Subnets / Peak Q64 ULP Drift | `16 / 16` flagship subnets measured (`SN8` peak `257` Q64.64 ULPs drift under IEEE-754 `math.sqrt`) |
| Anti-Synthetic Real-API Gate | Synthetic Placeholder Tokens | `0` across all V8.0 tools, 35 real-API fixtures, and README (`ok = true`) |
| Whole-Workspace 5-Bit AST-Hazard Scan (`--scan-dir`) | Graph / Findings / AST-Blocked / `codeFlows[]` / `fixes[]` | `15` files, `75` functions, `50` cross-file call edges, depth `2`, `25` real-API findings (`9` non-bypassable AST-hazard locked), `25/25` `codeFlows[]`, `25/25` `fixes[]` |
| GNU `patch` Remediation & `--sarif-diff` Gate | `patch --dry-run -p1` & `patch -p1` / `--sarif-diff` | `rc=0` / `rc=0`, `5` sink files patched, `21` hunks, post-patch `25 -> 0` findings (`25/25` 5-bit `0x1f` provenance verified), `15/15` `py_compile`, `25/25` runtime calls -> `0 rao`; `--sarif-diff [0, 1, 0]` |
| Hardened Real-API Subnet, Self-Dogfood & Zero-Overlap | `safe_subnet_v80` / `tools/verisubnet_v80_*.py` / `v29..v70` | `20` files / `100` fns / `75` cross-file edges / `25/25` 5-bit provenance & cross-file guards / `0` FP; authentic self-dogfood `0` FP (`4` files, `73` fns, `153` edges, `3` cycles broken); `0` / `0` bidirectional cross-overlap across all `16/16` prior suites |

### Per-Suite V8.0 Breakdown (`25` Real-API Bittensor Suites: `VS-V80-001` .. `VS-V80-025`)

| # | Rule ID | Canonical Name | Domain | Severity | CWE | Deterministic Audit Result (`64` Attacks + `16` Compliant) | Finney Block `#9,800,186->#9,803,883` Exposed Subnets |
| --- | --- | --- | --- | :---: | :---: | --- | --- |
| 1 | `VS-V80-001` | `SubtensorSwapAddLiquidityUnboundedTickRangeAndFloatSqrt` | `REAL_API_DTAO_CLMM_LIQUIDITY` | `CRITICAL` | `CWE-682` | `64 / 64` blocked, `0` FP, `36754.777455233 TAO` -> `0 rao` | `11` (SN1, SN3, SN5, SN9, SN13, SN18, SN19, SN21, SN34, SN44, SN56) |
| 2 | `VS-V80-002` | `SubtensorSwapModifyAndRemoveLiquidityZeroMinOutDrain` | `REAL_API_DTAO_CLMM_LIQUIDITY` | `CRITICAL` | `CWE-682` | `64 / 64` blocked, `0` FP, `33866.418063070 TAO` -> `0 rao` | `6` (SN4, SN5, SN8, SN9, SN44, SN51) |
| 3 | `VS-V80-003` | `SubtensorSwapToggleUserLiquidityAndFeeRateRugpull` | `REAL_API_DTAO_CLMM_LIQUIDITY` | `CRITICAL` | `CWE-284` | `64 / 64` blocked, `0` FP, `38873.141639762 TAO` -> `0 rao` | `8` (SN3, SN4, SN5, SN8, SN9, SN19, SN34, SN51) |
| 4 | `VS-V80-004` | `SubtensorBurnAlphaAndUnstakeAllAlphaUnboundedSlippage` | `REAL_API_DTAO_CLMM_LIQUIDITY` | `CRITICAL` | `CWE-682` | `64 / 64` blocked, `0` FP, `92128.621359149 TAO` -> `0 rao` | `10` (SN3, SN4, SN5, SN8, SN9, SN21, SN44, SN51, SN56, SN64) |
| 5 | `VS-V80-005` | `SubtensorSwapClaimProtocolFeesAndTickSpacingUnverified` | `REAL_API_DTAO_CLMM_LIQUIDITY` | `HIGH` | `CWE-682` | `64 / 64` blocked, `0` FP, `21110.291593637 TAO` -> `0 rao` | `8` (SN3, SN4, SN8, SN9, SN44, SN51, SN56, SN64) |
| 6 | `VS-V80-006` | `SubtensorCrowdloanCreateAndContributeUnboundedCapOrZeroLease` | `REAL_API_CROWDLOAN_LEASE_GOVERNANCE` | `CRITICAL` | `CWE-682` | `64 / 64` blocked, `0` FP, `37907.711796545 TAO` -> `0 rao` | `9` (SN3, SN4, SN5, SN8, SN9, SN34, SN44, SN51, SN64) |
| 7 | `VS-V80-007` | `SubtensorCrowdloanFinalizeDissolveAndRefundUnchecked` | `REAL_API_CROWDLOAN_LEASE_GOVERNANCE` | `CRITICAL` | `CWE-284` | `64 / 64` blocked, `0` FP, `54030.732087587 TAO` -> `0 rao` | `7` (SN1, SN3, SN4, SN5, SN9, SN34, SN51) |
| 8 | `VS-V80-008` | `SubtensorAdminUtilsSudoSetHyperparamsUnconstrained` | `REAL_API_CROWDLOAN_LEASE_GOVERNANCE` | `CRITICAL` | `CWE-284` | `64 / 64` blocked, `0` FP, `38368.454255232 TAO` -> `0 rao` | `13` (SN1, SN3, SN4, SN5, SN8, SN9, SN18, SN19, SN34, SN44, SN51, SN56, SN64) |
| 9 | `VS-V80-009` | `SubtensorSafeModeAndTxPauseEmergencyBypass` | `REAL_API_CROWDLOAN_LEASE_GOVERNANCE` | `HIGH` | `CWE-284` | `64 / 64` blocked, `0` FP, `22478.178422479 TAO` -> `0 rao` | `6` (SN3, SN4, SN5, SN9, SN34, SN51) |
| 10 | `VS-V80-010` | `SubtensorSenateAndTriumvirateProposalVoteUnchecked` | `REAL_API_CROWDLOAN_LEASE_GOVERNANCE` | `CRITICAL` | `CWE-284` | `64 / 64` blocked, `0` FP, `57807.830804311 TAO` -> `0 rao` | `7` (SN1, SN3, SN4, SN5, SN18, SN21, SN34) |
| 11 | `VS-V80-011` | `SubtensorMevShieldSubmitEncryptedWeakNonceOrStaleKey` | `REAL_API_MEVSHIELD_DRAND_COMMITMENTS` | `CRITICAL` | `CWE-330` | `64 / 64` blocked, `0` FP, `46320.776573090 TAO` -> `0 rao` | `7` (SN1, SN5, SN13, SN18, SN19, SN21, SN34) |
| 12 | `VS-V80-012` | `SubtensorDrandWritePulseUnverifiedBlsBeaconRound` | `REAL_API_MEVSHIELD_DRAND_COMMITMENTS` | `CRITICAL` | `CWE-347` | `64 / 64` blocked, `0` FP, `64985.073779382 TAO` -> `0 rao` | `9` (SN1, SN3, SN4, SN5, SN9, SN13, SN21, SN34, SN51) |
| 13 | `VS-V80-013` | `SubtensorCommitmentsSetCommitmentUnauthenticatedOrOversized` | `REAL_API_MEVSHIELD_DRAND_COMMITMENTS` | `HIGH` | `CWE-20` | `64 / 64` blocked, `0` FP, `32534.759552585 TAO` -> `0 rao` | `12` (SN1, SN3, SN4, SN8, SN9, SN18, SN19, SN21, SN34, SN44, SN51, SN64) |
| 14 | `VS-V80-014` | `SubtensorRegistrySetIdentityAndSubnetIdentityUnverified` | `REAL_API_MEVSHIELD_DRAND_COMMITMENTS` | `HIGH` | `CWE-345` | `64 / 64` blocked, `0` FP, `39949.866125033 TAO` -> `0 rao` | `6` (SN1, SN4, SN8, SN34, SN51, SN64) |
| 15 | `VS-V80-015` | `SubtensorCrv3RevealBlockDriftAndMechIdMismatch` | `REAL_API_MEVSHIELD_DRAND_COMMITMENTS` | `CRITICAL` | `CWE-362` | `64 / 64` blocked, `0` FP, `24611.091871249 TAO` -> `0 rao` | `6` (SN1, SN4, SN8, SN9, SN21, SN51) |
| 16 | `VS-V80-016` | `BittensorAsyncSubtensorUnencryptedWsAndTlsBypass` | `REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY` | `CRITICAL` | `CWE-319` | `64 / 64` blocked, `0` FP, `45772.084741965 TAO` -> `0 rao` | `9` (SN1, SN3, SN4, SN8, SN9, SN19, SN34, SN44, SN51) |
| 17 | `VS-V80-017` | `BittensorSynapseUnsafePickleYamlEvalDeserialization` | `REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY` | `CRITICAL` | `CWE-502` | `64 / 64` blocked, `0` FP, `47315.103438476 TAO` -> `0 rao` | `13` (SN1, SN3, SN4, SN5, SN8, SN9, SN18, SN19, SN21, SN34, SN44, SN51, SN64) |
| 18 | `VS-V80-018` | `BittensorAsyncDendriteUnboundedGatherAndMissingTimeout` | `REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY` | `HIGH` | `CWE-400` | `64 / 64` blocked, `0` FP, `39024.552097838 TAO` -> `0 rao` | `10` (SN1, SN4, SN8, SN9, SN18, SN19, SN21, SN34, SN44, SN51) |
| 19 | `VS-V80-019` | `BittensorWalletHardcodedMnemonicOrDevKeypairUri` | `REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY` | `CRITICAL` | `CWE-798` | `64 / 64` blocked, `0` FP, `70001.508551028 TAO` -> `0 rao` | `4` (SN4, SN8, SN56, SN64) |
| 20 | `VS-V80-020` | `BittensorBtcliShellInjectionAndSwallowedExtrinsicError` | `REAL_API_ASYNCSUBTENSOR_SYNAPSE_SECURITY` | `CRITICAL` | `CWE-78` | `64 / 64` blocked, `0` FP, `39232.828747368 TAO` -> `0 rao` | `6` (SN5, SN9, SN44, SN51, SN56, SN64) |
| 21 | `VS-V80-021` | `SubtensorMultisigAsMultiUnverifiedThresholdAndCallHash` | `REAL_API_MULTISIG_BALANCES_EVM_V2` | `CRITICAL` | `CWE-287` | `64 / 64` blocked, `0` FP, `43834.007880331 TAO` -> `0 rao` | `5` (SN3, SN4, SN5, SN34, SN51) |
| 22 | `VS-V80-022` | `SubtensorBalancesTransferAllowDeathExistentialReap` | `REAL_API_MULTISIG_BALANCES_EVM_V2` | `HIGH` | `CWE-682` | `64 / 64` blocked, `0` FP, `44820.632377695 TAO` -> `0 rao` | `6` (SN5, SN9, SN13, SN19, SN44, SN56) |
| 23 | `VS-V80-023` | `SubtensorEvmAlphaPrecompileAndCallGasUnbounded` | `REAL_API_MULTISIG_BALANCES_EVM_V2` | `CRITICAL` | `CWE-682` | `64 / 64` blocked, `0` FP, `6171.921242276 TAO` -> `0 rao` | `1` (SN5) |
| 24 | `VS-V80-024` | `SubtensorSubtokenErc20BridgeWeiRaoScaleMismatch` | `REAL_API_MULTISIG_BALANCES_EVM_V2` | `CRITICAL` | `CWE-682` | `64 / 64` blocked, `0` FP, `103810.921856391 TAO` -> `0 rao` | `14` (SN3, SN4, SN5, SN8, SN9, SN13, SN18, SN19, SN21, SN34, SN44, SN51, SN56, SN64) |
| 25 | `VS-V80-025` | `SubtensorPendingChildkeyCooldownAndTakeCascadeDrift` | `REAL_API_MULTISIG_BALANCES_EVM_V2` | `CRITICAL` | `CWE-362` | `64 / 64` blocked, `0` FP, `40387.133429393 TAO` -> `0 rao` | `10` (SN1, SN3, SN4, SN5, SN9, SN13, SN18, SN21, SN34, SN51) |

## Clean-Room Reproduction Commands

```bash
# 1. Verify committed V8.0 175-rule real-API & Finney invariant report bit-for-bit
python3 -O -B -W error tools/verisubnet_v80_real_api_auditor.py \
  --verify-report benchmarks/verisubnet_v80_175rule_real_api_report.json

# 2. Validate committed 175-rule Finney Mainnet OASIS SARIF 2.1.0 report (1032 findings)
python3 -O -B -W error tools/verisubnet_v80_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v80_finney_175rule_code_scanning.sarif.json

# 3. Run whole-workspace 5-bit AST-hazard V8.0 scan, emit 175-rule SARIF codeFlows[]/fixes[] + unified patch
python3 -O -B -W error tools/verisubnet_v80_sarif_and_patch_exporter.py \
  --scan-dir fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80 \
  --out-sarif /tmp/v80_subnet_autofix.sarif.json \
  --emit-patch /tmp/v80_subnet_autofix.patch

# 4. Run all twenty cumulative test suites (v2.6..v8.0)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```

## Complete 175-Rule OASIS SARIF v2.1.0 Catalog

#### VS-YUMA-001
- **Name**: `UnilateralMajorityCartelRisk` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-284`
- Single validator controls > 50% of on-chain StakeWeight (Nakamoto-50 == 1), enabling unilateral Yuma consensus capture.

#### VS-YUMA-002
- **Name**: `DuopolyOrHighHHIConcentration` | **Severity**: `HIGH` (`8.2`) | **CWE**: `CWE-284`
- Subnet StakeWeight exhibits duopoly control (Nakamoto-50 == 2) or high antitrust concentration (HHI >= 2500 bps).

#### VS-YUMA-003
- **Name**: `Top3CoalitionSupermajorityExposure` | **Severity**: `HIGH` (`7.5`) | **CWE**: `CWE-693`
- Top-3 validators jointly control >= 85.00% of StakeWeight, creating acute multi-validator collusion risk.

#### VS-YUMA-004
- **Name**: `OnChainKappa50PctTieBoundaryGap` | **Severity**: `MODERATE` (`5.8`) | **CWE**: `CWE-682`
- Subnet configures Kappa < 32768 (default 32767 = 49.999237%), leaving a 50.00% stake-tie cartel unpenalized.

#### VS-YUMA-005
- **Name**: `WeightCopyingFrontRunExposure` | **Severity**: `HIGH` (`7.8`) | **CWE**: `CWE-362`
- Weight-copying front-run bypassed Commit-Reveal domain separation or timelock window.

#### VS-YUMA-006
- **Name**: `CartelEmissionDrainOrRaoDrift` | **Severity**: `CRITICAL` (`9.8`) | **CWE**: `CWE-682`
- Non-zero minority cartel emission drain or integer rao conservation drift detected.

#### VS-POI-001
- **Name**: `SybilRelayOrUnverifiedInferenceLeak` | **Severity**: `CRITICAL` (`9.1`) | **CWE**: `CWE-345`
- Sybil relay theft, lazy layer skip, or tampered logits evaded O(1) Proof-of-Inference verification.

#### VS-CRV3-001
- **Name**: `CommitRevealTimelockOrDigestFailure` | **Severity**: `HIGH` (`8.0`) | **CWE**: `CWE-347`
- Early, expired, or digest-mismatched CRv3 reveal bypassed verification.

#### VS-DTAO-001
- **Name**: `DynamicTaoAmmSlippageAndSandwichExposure` | **Severity**: `HIGH` (`8.4`) | **CWE**: `CWE-682`
- dTAO alpha-pool holds < 10,000 TAO, suffers >= 10.00% price impact on a 1,000-TAO stake, or exposes unprotected sandwich MEV.

#### VS-DTAO-002
- **Name**: `DynamicTaoReserveDrainOrRoundingLeak` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-682`
- Single-validator Alpha unstake drains >= 25.00% of TAO reserves, Alpha_out/Alpha_in overhang >= 2.00x, or k-invariant fails.

#### VS-CRV3-002
- **Name**: `CommitRevealCrossTempoDelayedWeightCopying` | **Severity**: `HIGH` (`8.1`) | **CWE**: `CWE-345`
- Validator mirrors peer CRv3 weights across tempos (lag=1..3) with >= 9200 bps cosine and >= 1000 bps asymmetric copy margin.

#### VS-CRV3-003
- **Name**: `SybilCartelWeightCliqueCollusion` | **Severity**: `CRITICAL` (`9.3`) | **CWE**: `CWE-284`
- Synchronized validator clique exhibits lockstep weights (>= 9850 bps cosine, >= 9750 bps Spearman) diverging from PoI consensus.

#### VS-DTAO-003
- **Name**: `DynamicTaoReserveVelocityDrainOrOverhangSurge` | **Severity**: `HIGH` (`8.3`) | **CWE**: `CWE-682`
- Multi-block Finney audit detected rapid dTAO reserve drain (<= -100 bps) or severe Alpha_out/Alpha_in overhang expansion (>= +1000 bps).

#### VS-YUMA-009
- **Name**: `EpochStakeConcentrationSurge` | **Severity**: `HIGH` (`8.5`) | **CWE**: `CWE-284`
- Multi-block Finney audit detected Nakamoto-50 regression, >= +250 bps Top-1 StakeWeight surge, or >= +200 bps HHI jump.

#### VS-DTAO-004
- **Name**: `DynamicTaoAmmPoolSlippageAndTwapManipulation` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- dTAO AMM swap omits limit_price/min_alpha_out slippage cap (allow_partial=True) or exposes >= 200 bps TWAP manipulation without twap_guard_bps.

#### VS-CRV2-001
- **Name**: `CommitRevealV2ValidatorWeightCopyingAndTimingLeak` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-362`
- Commit-Reveal v2 validator uses weak/predictable salt (< 32 bytes), lacks netuid/hotkey/version_key domain separation, or permits early/copycat reveal timing.

#### VS-CRV2-002
- **Name**: `CommitRevealV2ZeroSaltOrCrossSubnetCommitReplay` | **Severity**: `HIGH` (`8.3`) | **CWE**: `CWE-347`
- Subnet disables Commit-Reveal v2 (`commit_reveal_weights_enabled=False`) or sets `commit_reveal_period=0`, exposing cross-subnet and same-tempo commit replay.

#### VS-EXT-001
- **Name**: `SubtensorExtrinsicReplayAndMissingMortalityGuard` | **Severity**: `CRITICAL` (`9.1`) | **CWE**: `CWE-294`
- Subtensor signed extrinsic uses immortal era (`era='immortal'` / `0x00`) or omits genesis_hash, spec_version, tx_version, and monotonic nonce replay protection.

#### VS-GOV-001
- **Name**: `SubnetOwnerHyperparameterTempoRugpull` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-284`
- Subnet owner hyperparameter or tempo rugpull without timelock, multisig, or safe bounds.

#### VS-SLIP-002
- **Name**: `DtaoStakingSlippageUnboundedAlphaSandwich` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- dTAO Alpha-to-TAO staking/unstaking slippage floor missing or allow_partial enabled.

#### VS-EPI-003
- **Name**: `UnauthenticatedAxonEpistulaSignatureNonceReplay` | **Severity**: `CRITICAL` (`9.3`) | **CWE**: `CWE-294`
- Axon Epistula v2 RPC omits signature verification, timestamp drift window, or UUID nonce replay cache.

#### VS-DEL-004
- **Name**: `UnboundedStakeWeightConcentrationAndDelegateTakeManipulation` | **Severity**: `HIGH` (`8.1`) | **CWE**: `CWE-269`
- Unbounded validator delegate take hike (> 1800 bps / no cooldown) or extreme Finney stake concentration.

#### VS-V31-001
- **Name**: `DtaoAlphaPoolBidirectionalSlippageSandwichInvariant` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- dTAO alpha-pool add_stake/remove_stake omits positive min_out_rao, <=150 bps price-impact bound, or x*y=k invariant check.

#### VS-V31-002
- **Name**: `SubnetOwnerTakeRateAndEmissionBurnManipulation` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-284`
- Subnet owner take-rate (> 1800 bps), silent emission burn (> 2000 bps), short notice (< 10 tempos), or unsafe tempo outside [100, 720].

#### VS-V31-003
- **Name**: `CommitRevealV3WeightRevealEpochDriftReplay` | **Severity**: `HIGH` (`8.6`) | **CWE**: `CWE-294`
- CRv3 weight-reveal handler allows stale salt replay, expired reveal window (> 3 tempos), unbound epoch commitment, or tempo outside [100, 720].

#### VS-V31-004
- **Name**: `ValidatorDelegationRoundingDustDrainAccountingDrift` | **Severity**: `HIGH` (`8.4`) | **CWE**: `CWE-682`
- Validator delegation accounting omits >= 0.1 TAO dust floor or exact integer divmod remainder reconciliation (nonzero rao drift).

#### VS-V31-005
- **Name**: `ColdkeySwapAndChildkeyTakePrivilegeEscalation` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-269`
- Coldkey swap lacks >= 36,000-block cooldown / multisig, or childkey take (> 1800 bps) / proportion (> 65535) lacks guardrails.

#### VS-V32-001
- **Name**: `HotkeyColdkeySwapPendingWeightAndStakeHijack` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-362`
- Hotkey/coldkey swap carries over pending weights/commits or redirects active delegation without freeze, ownership proof, or >= 2-tempo barrier.

#### VS-V32-002
- **Name**: `ChildHotkeyTakeRateOscillationAndYieldDrain` | **Severity**: `CRITICAL` (`9.3`) | **CWE**: `CWE-682`
- Child-hotkey take scheduler allows payout-boundary sandwiching, > 100 bps step jumps, < 20-tempo lock, < 10-tempo upward delay, or > 1800 bps multi-hop cascade.

#### VS-V32-003
- **Name**: `ValidatorMinerSelfDealingAndCliqueWeightClipping` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-284`
- Yuma scoring permits same-coldkey self-voting, skips consensus C_j clipping, sets kappa < 32768, exceeds 2500 bps clique share, or disables bond EMA penalty.

#### VS-V32-004
- **Name**: `SubnetImmunityPeriodAndUidDeregistrationGriefing` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-400`
- UID registration/pruning allows immune-UID eviction, non-lowest prune ordering, < 0.1 TAO recycle burn, > 1 reg/block, or disabled burn-difficulty adjustment.

#### VS-V32-005
- **Name**: `RootProportionVsAlphaPoolCrossSubnetEmissionArbitrage` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Cross-subnet emission router uses unsmoothed spot price, > 150 bps hop slippage, < 1,000 TAO reserve floor, > 1800 bps root weight, or > 2500 bps emission share.

#### VS-V33-001
- **Name**: `CommitRevealV3DrandTimelockReplayAndWindowGriefing` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-347`
- CRv3 Drand reveal omits beacon signature verification, round replay check, >= 360-block delay, <= 720-block window, or >= 500 bps unrevealed slash.

#### VS-V33-002
- **Name**: `SenateTriumvirateQuorumSpoofAndEmergencyVetoBypass` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-284`
- Senate/Triumvirate governance permits < 6667 bps quorum, missing Triumvirate cosign, expired vote reuse, < 1440-block veto timelock, or > 1500 bps senator weight.

#### VS-V33-003
- **Name**: `ColdkeyProxyMultisigAnyDelegatePrivilegeEscalation` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-269`
- Coldkey staking proxy allows ProxyType::Any escalation, < 2-of-N multisig, unrevoked/unbounded TTL (> 7200 blocks), or < 360-block announcement delay.

#### VS-V33-004
- **Name**: `LiquidAlphaWeightCopyingEwmaSybilDividendSiphon` | **Severity**: `HIGH` (`8.6`) | **CWE**: `CWE-345`
- Liquid-Alpha bond scorer disables bounds, weakens EWMA correlation cap (> 9200 bps), sets alpha_high > 58982, skips >= 4-tempo warmup, or drops mimicry penalty.

#### VS-V33-005
- **Name**: `DynamicEmissionPoolDustTruncationAndReserveDrift` | **Severity**: `HIGH` (`8.5`) | **CWE**: `CWE-682`
- Dynamic emission reconciler drops integer dust, permits nonzero drift, skips recycle-burn reserve reconciliation, lowers floor < 1000 rao, or uncaps overhang > 20000 bps.

#### VS-V34-001
- **Name**: `DtaoPoolLiquiditySnipingFrontRunAndCommitWindowLock` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-362`
- dTAO add_stake_limit omits limit_price enforcement, exceeds 100 bps snipe slippage, allows partial fills, skips >= 2-block commit window, or accepts < 20,000 TAO pools.

#### VS-V34-002
- **Name**: `AlphaStakeUnwindingSlippageDrainAndReserveKInvariant` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- Alpha remove_stake_limit omits price floor, skips post-unwind k_after>=k_before invariant, allows > 1500 bps reserve shock, < 360-block cooldown, or > 1000 bps tempo share.

#### VS-V34-003
- **Name**: `ColdkeySwapScheduleTimelockAndMultisigQuorumHijack` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-269`
- schedule_swap_coldkey allows < 36000-block timelock, < 2-of-N multisig quorum, missing quorum proof, unfrozen stake during arbitration, or proxy-initiated coldkey swaps.

#### VS-V34-004
- **Name**: `NeuronWeightSetBriberyCommitRevealBypassAndCopyCollusion` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-345`
- Validator set_weights bypasses commit_weights, permits > 1500 bps PoI bribe divergence, > 9000 bps copy-weight cosine, < 256-bit salt, or omits [500..2500] bps bribe slash.

#### VS-V34-005
- **Name**: `CrossSubnetRootAlphaEmissionsManipulationAndStaleTempoCheckpoint` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-682`
- Cross-subnet emission router uses spot price instead of EMA, allows > 360-block stale tempo checkpoints, > 1800 bps root prop, > 500 bps epoch swing, or nonzero checkpoint drift.

#### VS-V35-001
- **Name**: `NeuronRegistrationImmunityRecycleGriefingAndBurnedRegisterSpam` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-400`
- burned_register omits rate limit, permits > 3 regs/interval, < 5000-block immunity, < 0.1 TAO burn floor, or < 2 pruning grace epochs.

#### VS-V35-002
- **Name**: `AxonEndpointSsrfIpSpoofingAndDuplicateIpSybilRing` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-918`
- serve_axon permits non-global/loopback/metadata/IPv4-mapped-IPv6 SSRF IPs, privileged ports < 1024, > 1 UID/IP, or > 4 UIDs per cluster prefix.

#### VS-V35-003
- **Name**: `YumaWeightVectorSaturationZeroSumAndOutlierDividendStarvation` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-682`
- Yuma weight sanitizer allows zero-sum vectors, < 4 nonzero targets, > 3500 bps single-UID weight, > 500 bps self-weight, or > 7500 bps Gini.

#### VS-V35-004
- **Name**: `ValidatorDelegateTakeInstantaneousRugPullAndMissingNoticeWindow` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-285`
- delegate_take permits > 1800 bps cap, > 200 bps single-step hike, < 7200-block timelock, < 3600-block delegator notice, or mid-epoch skim.

#### VS-V35-005
- **Name**: `TempoSkewDynamicBurnFeeAndStaleMovingPriceEmaManipulation` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-682`
- Dynamic burn/EMA window disables moving_price alpha bounds, allows > 360-block staleness, tempo outside [180..720], or > 1500 bps burn step.

#### VS-V36-001
- **Name**: `SubtensorEvmPrecompileAddressMappingAndDelegatecallBypass` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-345`
- EVM precompile (0x0800..0x0805) omits canonical Blake2b('evm:'||H160) mapping, DELEGATECALL block, reentrancy lock, chain-id 964 check, or <= 8 batch cap.

#### VS-V36-002
- **Name**: `DendriteSynapseHeaderNonceReplayAndStreamingPayloadDos` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-400`
- Dendrite/Synapse handler allows bt_header_nonce replay, spoofed axon hotkey responses, > 4 MiB streaming OOM bombs, > 30s timeouts, or body-hash tampering.

#### VS-V36-003
- **Name**: `SubtensorUtilityBatchNonAtomicRevertAndPriorityTipMev` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-362`
- Utility::batch permits non-atomic partial commits, nesting depth > 2, > 16 calls, > 0.01 TAO priority-tip MEV, or cross-epoch tempo-boundary straddling.

#### VS-V36-004
- **Name**: `SubnetLeaseAndCrowdloanBeneficiaryRefundHijack` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-284`
- Subnet lease/crowdloan allows mutable beneficiary hijack, admin escrow sweeps, < 0.1 TAO dust deposits, > 1-year lease duration, or nonzero-escrow dissolve.

#### VS-V36-005
- **Name**: `ValidatorPermitTop64TieBreakAndStaleMetagraphNanBypass` | **Severity**: `HIGH` (`9.0`) | **CWE**: `CWE-682`
- vpermit/weight pipeline permits NaN/Inf scores, non-deterministic Top-64 ties, > 100-block stale metagraphs, < 1000 TAO stake floor, or non-65535 u16 sum.

#### VS-V37-001
- **Name**: `TaoFlowMultiMechanismSubSubnetEmissionSplitHijack` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- TAO-Flow multi-mechanism (mechanism_id) split omits u16=65535 sum check, <= 4 mechanism cap, >= 7200-block notice, domain sep, or <= 8000 bps cap.

#### VS-V37-002
- **Name**: `RootDividendClaimAndRecycleAlphaReserveAccountingDrain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- root_dividend claim & recycle_alpha handler omits RootClaimType lock, >= 0.1 TAO floor, exact burn reconciliation, <= 1000 bps cap, or monotonic cursor.

#### VS-V37-003
- **Name**: `NeuronPruningAndRegistrationBurnImmunityCapRace` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-400`
- neuron_pruning & registration_burn handler drops immune-UID shield, [0.1..100 TAO] burn clamp bounds, or <= 2 evictions/block rate cap.

#### VS-V37-004
- **Name**: `HotkeySwapScheduleCooldownAndChildkeyTakeRateCeilingBypass` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-269`
- hotkey_swap_schedule & childkey_take_rate handler weakens >= 7200-block cooldowns, coldkey auth, <= 1800 bps ceiling, or next-epoch activation.

#### VS-V37-005
- **Name**: `SubstrateMultisigCallEd25519PrecompileReplayAndSubnetIdentityHijack` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-347`
- multisig_call / ed25519_precompile / subnet_identity handler allows 1-of-N downgrade, timepoint replay, high-S malleability, or phishing URIs.

#### VS-V38-001
- **Name**: `TransferStakeAndSwapStakeCrossColdkeySlippageOriginBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- transfer_stake / swap_stake omits origin coldkey sig, <= 300 bps slippage cap, >= 0.1 TAO output floor, or cross-subnet conservation.

#### VS-V38-002
- **Name**: `PowRegisterDifficultyNonceReplayAndRateCapBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- pow_register omits >= 10^7 difficulty floor, nonce-replay lock, <= 3 regs/block cap, or exact 256-bit work-target verification.

#### VS-V38-003
- **Name**: `DissolveNetworkAndSubnetLockedTimelockPoolRefundBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-285`
- dissolve_network / set_subnet_locked omits owner coldkey sig, >= 7200-block timelock, >= 100 TAO lock deposit, or exact pool refund conservation.

#### VS-V38-004
- **Name**: `SubnetHyperparamWeightsVersionBondsAvgActivityCutoffPoisoning` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-400`
- Subnet hyperparam handler omits weights_version_key monotonicity, [500k..975k] bonds_moving_avg bounds, >= 360 activity_cutoff, or >= 360 cooldown.

#### VS-V38-005
- **Name**: `EvmWithdrawEthChainIdEip155LowSReplayAndWeiToRaoConservationBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-345`
- evm_withdraw / eth_chain_id omits EIP-155 chain ID (964/945), secp256k1 low-S (<= N/2), nonce-replay lock, or exact 10^9 wei->rao conservation.

#### VS-V39-001
- **Name**: `MevShieldSubmitEncryptedNextBlockRevealAndPayloadIntegrityBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-327`
- MevShield submit_encrypted omits NextKey epoch binding, AEAD ciphertext tag, <= 16384B cap, commitment dedup, or <= 2-block reveal lag.

#### VS-V39-002
- **Name**: `DtaoClmmTickOrderZeroLiquidityFeeAndPositionAccountingBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- dTAO CLMM add/modify/remove_liquidity omits strict tick_low < tick_high, tick-spacing alignment, zero-liquidity fee rejection, >= 0.1 TAO floor, or 0-rao reserve conservation.

#### VS-V39-003
- **Name**: `AssociateEvmKeyEip712ChainId964NonceAndBindingOverwriteBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-345`
- associate_evm_key omits EIP-712 domain separator, Subtensor chain_id 964/945, H160 low-S ownership proof, block expiry, or silent-overwrite lock.

#### VS-V39-004
- **Name**: `ColdkeyAutoStakeHotkeyAndUnstakeAllAlphaSlippageAuthBypass` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-284`
- set_coldkey_auto_stake_hotkey / unstake_all_alpha omits coldkey origin sig, registered hotkey check, <= 250 bps impact guard, or 0-rao conservation.

#### VS-V39-005
- **Name**: `StartCallServingRateLimitAndWeightsSetRateLimitBypass` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-770`
- start_call / serving_rate_limit / weights_set_rate_limit omits owner sig, >= 360 warmup, [50..1440] serving cap, [100..720] weights cap, or once-only lock.

#### VS-V40-001
- **Name**: `BurnAlphaDeflationShockSolvencyFloorAndSupplyConservationBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- burn_alpha omits owner origin sig, <= 500 bps single-burn cap, >= 0.1 Alpha dust floor, >= 100 Alpha solvency floor, or 0-rao supply conservation.

#### VS-V40-002
- **Name**: `PalletCommitmentsMaxSpaceDepositRateLimitAndRevealSpoofBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-400`
- pallet_commitments::set_commitment omits hotkey origin sig, <= 128B MaxSpace cap, >= 0.1 TAO deposit, [100..720] rate-limit, or reveal-block integrity.

#### VS-V40-003
- **Name**: `AdminFreezeWindowTempoBoundaryHyperparamFrontRunBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-362`
- admin_freeze_window omits governance sig, [10..120]-block freeze bounds, tempo-boundary hyperparam lock, or nested batch smuggle rejection.

#### VS-V40-004
- **Name**: `SafeModeAndTxPauseCircuitBreakerDurationAndEscapeHatchBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- pallet_safe_mode / pallet_tx_pause omits >= 3/5 Triumvirate quorum, [360..7200]-block duration cap, >= 100 TAO deposit, emergency unstake whitelist, or >= 360-block cooldown.

#### VS-V40-005
- **Name**: `RootRegisterTop64StakeFloorEvictionOrderAndSybilCapBypass` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-285`
- pallet_subtensor::root_register omits coldkey sig, >= 1000-TAO stake floor, lowest-stake eviction order, >= 360-block cooldown, or 1-slot-per-coldkey Sybil cap.

#### VS-V41-001
- **Name**: `MechanismWeightsDomainBindingCapAndCrossMecidReplayBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-345`
- set_mechanism_weights omits mecid domain-bound sig, <= 4 mechanism cap, [100..720] rate-limit, <= 65535 u16 sum, or cross-mecid replay nonce.

#### VS-V41-002
- **Name**: `ServePrometheusSsrfPrivateIpPortCollisionAndRateLimitBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-918`
- serve_prometheus omits hotkey sig, private/loopback/metadata/CGNAT SSRF IP rejection, >= 1024 port floor, [50..720] cooldown, or <= 2 endpoints/IP cap.

#### VS-V41-003
- **Name**: `RootClaimTypeKeepSubnetsBloatCooldownAndAutoSwapSlippageBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- set_root_claim_type omits coldkey sig, <= 16 KeepSubnets cap, [360..7200]-block switch cooldown, <= 200 bps auto-swap slippage cap, or active netuid check.

#### VS-V41-004
- **Name**: `DrandWritePulseBls12381SigMonotonicRoundAndQuicknetChainBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-347`
- pallet_drand::write_pulse omits BLS12-381 sig verify, Quicknet chain-hash lock, monotonic round step, <= 2-step future skew cap, or >= 50 TAO relayer bond.

#### VS-V41-005
- **Name**: `SubnetMovingAlphaEmaOracleTakeoverAndStakeLimitBypass` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-285`
- sudo_set_subnet_moving_alpha / set_stake_limit omits governance sig, [50..500] bps EMA clamping, >= 720-block cooldown, or >= 10 TAO stake-limit floor.

#### VS-V50-001
- **Name**: `AlphaPoolReserveRatioDesyncAndUncappedRecycleArbitrage` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- recycle_alpha omits caller sig, <= 15000 bps overhang gate, <= 300 bps recycle shock cap, >= 500 TAO depth floor, or exact reserve conservation.

#### VS-V50-002
- **Name**: `StakeLimitDustSplittingFeeBypassAndMinFloorCollapse` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- add_stake_limit / remove_stake_limit allows dust-splitting fee bypass, < 0.001 TAO floor, > 5 ops/block, zero swap fee, or partial fills.

#### VS-V50-003
- **Name**: `MoveStakeCrossHotkeyPoolConservationAndLimitPriceBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- move_stake omits coldkey auth, <= 200 bps slippage cap, >= 0.1 TAO floor, dual-pool k-conservation, or >= 50-block cooldown.

#### VS-V50-004
- **Name**: `SwapStakeLimitDualPoolStaleQuoteAndPartialFillSandwich` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-362`
- swap_stake_limit accepts > 3-block stale quotes, allow_partial fills, > 150 bps dual-pool slippage, < 0.1 TAO output, or non-atomic reverts.

#### VS-V50-005
- **Name**: `DtaoRootTaoWeightTauDecayCliffAndEmissionSkew` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-682`
- TaoWeight root-vs-alpha parameter omits Senate sig, <= 100 bps step delta, [500..2500] bps bounds, or >= 7200-block update cooldown.

#### VS-V50-006
- **Name**: `YumaBondsPenaltyAndLiquidAlphaBoundsSniping` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Yuma BondsPenalty & AlphaValues omit bond penalty activation, >= 32768 u16 penalty floor, [6554..58982] liquid-alpha bounds, or alpha_low < alpha_high.

#### VS-V50-007
- **Name**: `MinAllowedWeightsAndMaxWeightsLimitMonopolyBypass` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-284`
- set_min_allowed_weights / set_max_weights_limit permits single-miner monopoly (< 4 min weights, > 32768 u16 max weight, or missing owner auth/cooldown).

#### VS-V50-008
- **Name**: `YumaEmaBondResetAndUncappedBondRateRampHijack` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-682`
- BondsResetOn / Yuma3On transition omits governance sig, >= 7200-block notice, <= 1000 bps bond ramp cap, conservation check, or >= 14400-block upgrade cooldown.

#### VS-V50-009
- **Name**: `ValidatorDividendsU16NormalizationZeroDenomSiphon` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- Yuma validator dividend normalization omits zero-denominator guard, exact u16==65535 sum, 0-rao dust drift cap, >= 100 TAO stake floor, or pro-rata check.

#### VS-V50-010
- **Name**: `ChildkeyDelegationGraphCycleAndCompoundedTakeOverflow` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-269`
- set_children permits multi-hop delegation cycles, > 2 hop depth, > 5 children/parent, > 1800 bps compounded take, or < 7200-block pending activation.

#### VS-V50-011
- **Name**: `BatchCommitCrv3WeightsNetuidBindCiphertextCapAndRoundBounds` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-400`
- batch_commit_crv3_weights omits per-item netuid bind, <= 1024 B ciphertext cap, <= 16 batch items, [1..1000] round lead, or >= 100-block rate limit.

#### VS-V50-012
- **Name**: `RevealMechanismWeightsCrossMecidSaltReuseAndWindowDrift` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-330`
- reveal_mechanism_weights permits cross-mecid salt reuse, < 32-byte salt, > 3-tempo reveal drift, missing preimage domain tag, or out-of-order reveal.

#### VS-V50-013
- **Name**: `CommitRevealVersionDowngradeWithoutTimelockNotice` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-757`
- sudo_set_commit_reveal_weights_version allows unannounced CRv3->CRv2/plaintext downgrade, < v3 floor, < 7200-block notice, or dropping pending commits.

#### VS-V50-014
- **Name**: `DrandPulseBacklogEvictionRoundGapAndQueueStarvation` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-400`
- pallet_drand timelocked queue omits <= 256 item cap, <= 10 round-gap stall bound, >= 0.1 TAO commit deposit, FIFO eviction, or expired GC.

#### VS-V50-015
- **Name**: `EvmStakingPrecompileV2CallerSpoofGasGriefAndWeiDustLoss` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-682`
- StakingPrecompileV2 (0x0805) omits H160->SS58 caller binding, DELEGATECALL block, >= 50k gas stipend, exact 1e9 wei/rao divisibility, or <= 200 bps slippage.

#### VS-V50-016
- **Name**: `EvmNeuronPrecompileWeightArrayDosVersionKeyAndStaticcallGuard` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-400`
- NeuronPrecompile (0x0804) permits > 256 weight array DoS, unchecked version_key, STATICCALL mutation, missing hotkey auth, or < 2500 gas/UID.

#### VS-V50-017
- **Name**: `EvmMetagraphPrecompileUnboundedReadAmplificationAndStaleOracle` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-400`
- MetagraphPrecompile (0x0802) permits > 64 UID unbounded read amplification, > 10-block stale views, unmetered reads, unregistered netuids, or spot oracle.

#### VS-V50-018
- **Name**: `EvmSubnetPrecompileUnauthorizedHyperparamAndDelegatecallOrigin` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- SubnetPrecompile (0x0803) omits owner H160 binding, DELEGATECALL block, >= 360-block hyperparam cooldown, chain-id 964 lock, or param bounds.

#### VS-V50-019
- **Name**: `EvmEd25519Sr25519VerifyPrecompileMalleabilityAndMsgLenDos` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-347`
- Ed25519/Sr25519 Verify precompile (0x0402/0x0403) accepts malleable scalars, > 4096 B msg DoS, identity pubkeys, non-64 B sigs, or < 15k gas floor.

#### VS-V50-020
- **Name**: `ColdkeySwapArbitrationCancelWindowAndStakeFreezeBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-362`
- schedule_swap_coldkey omits dispute lock, >= 7200-block cancel window, stake/unstake freeze, contested-swap multisig arbitration, or >= 1 TAO deposit.

#### VS-V50-021
- **Name**: `RegisterNetworkWithIdentityLockCostFloorAndMetadataBloat` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-400`
- register_network_with_identity weakens >= 100 TAO lock cost, > 1024 B metadata cap, strict HTTPS URL check, lock-cost conservation, or >= 720-block rate limit.

#### VS-V50-022
- **Name**: `PureProxyZeroDelayAnnounceTakeoverAndCallHashMismatch` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-284`
- pallet_proxy::announce / proxy_announced allows < 720-block delay, call-hash mismatch, missing reject_announcement hook, > 8 pending calls, or ProxyType::Any.

#### VS-V50-023
- **Name**: `SubnetOwnerCutSpikeAndTempoBoundaryEmissionSkew` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- SubnetOwnerCut permits > 1800 bps owner cut, > 200 bps step hike, < 7200-block notice, mid-tempo activation skew, or broken emission conservation.

#### VS-V60-001
- **Name**: `CrossPalletMoveStakeToSwapColdkeyRaceChain` | **Severity**: `CRITICAL` (`9.8`) | **CWE**: `CWE-362`
- Cross-pallet move_stake -> schedule_swap_coldkey call chain omits atomic stake freeze, dual-pool k-lock, >= 36000-block swap barrier, multisig quorum, or zero-drift reconciliation.

#### VS-V60-002
- **Name**: `MultiHopAddRemoveSwapStakeArbitrageLoopChain` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-682`
- 3-hop add_stake_limit -> swap_stake_limit -> remove_stake_limit loop omits <= 150 bps cumulative slippage cap, monotonic k-invariant, >= 2-tempo cooldown, partial-fill block, or >= 1000 TAO solvency floor.

#### VS-V60-003
- **Name**: `CrossPalletProxyAnnounceToUnstakeAllDrainChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-269`
- Cross-pallet pallet_proxy::announce -> unstake_all_alpha -> transfer_stake chain permits ProxyType::Any, < 360-block delay, > 1000 bps per-tempo drain, call-hash drift, or missing coldkey revoke hook.

#### VS-V60-004
- **Name**: `MultiBlockAutoStakeRecyclingFeeEvasionChain` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-682`
- Multi-block recycle_alpha -> set_auto_stake -> dust-split chain disables ceil-fee rounding, drops < 0.001 TAO floor, allows > 5 ops/block, < 5 bps fee, or cross-block fee drift.

#### VS-V60-005
- **Name**: `RootRegisterToAlphaClaimTypeSiphonChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-284`
- Cross-subnet root_register (SN0) -> set_root_claim_type -> recycle_alpha chain exceeds 1800 bps root weight, < 7200-block claim timelock, > 2500 bps emission share, or drops 0-rao conservation.

#### VS-V60-006
- **Name**: `MultiHopChildkeyTakeCascadeAndCycleEscalationChain` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-269`
- Multi-hop set_children -> set_childkey_take delegation chain omits DFS cycle rejection, depth <= 3 bound, <= 1800 bps compounded take cap, >= 7200-block cooldown, or exact u16 proportion sum.

#### VS-V60-007
- **Name**: `CrossTempoHotkeySwapToYumaBondHijackChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-362`
- Cross-tempo swap_hotkey -> set_weights -> Yuma bond inheritance chain skips pending weight flush, unbonded EMA reset, >= 2-tempo barrier, destination sig proof, or delegation freeze.

#### VS-V60-008
- **Name**: `CrossMechanismCrv3BatchToLiquidAlphaCollusionChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-345`
- Cross-mechanism batch_commit_crv3_weights -> reveal_mechanism_weights -> LiquidAlpha chain omits mecid salt binding, Drand verify, <= 9200 bps cosine cap, <= 58982 alpha_high, or >= 4-tempo warmup.

#### VS-V60-009
- **Name**: `MultiBlockYumaMinMaxWeightsAndBondsResetCaptureChain` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-682`
- Multi-block set_min_allowed_weights -> BondsResetOn -> set_weights chain permits < 4 weight targets, < 7200-block notice, kappa < 32768, > 3500 bps single-UID weight, or skipped C_j clipping.

#### VS-V60-010
- **Name**: `MultiValidatorU16DividendDustAndVpermitTieBreakSiphonChain` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- Cross-stage vpermit Top-64 -> u16==65535 norm -> dividend payout chain allows NaN/Inf, non-deterministic tie-break, < 1000 TAO vpermit floor, zero-denom panic, or nonzero rao drift.

#### VS-V60-011
- **Name**: `MultiBlockDtaoTwapDriftAndSandwichCompoundChain` | **Severity**: `CRITICAL` (`9.8`) | **CWE**: `CWE-682`
- Multi-block add_stake_limit -> victim swap -> remove_stake_limit replay chain omits <= 100 bps TWAP guard, <= 100 bps slippage cap, allow_partial=False, k_after>=k_before, or >= 2-block commit lock.

#### VS-V60-012
- **Name**: `CrossSubnetMovingAlphaEmaPoisonToEmissionDrainChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- Multi-tempo subnet_moving_alpha -> TAO-Flow emission router chain omits <= 1000 bps EMA alpha clamp, <= 360-block staleness cap, <= 500 bps epoch swing cap, EMA pricing, or 0-rao conservation.

#### VS-V60-013
- **Name**: `MultiBlockClmmTickJitMintBurnFeeSkimChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-362`
- 2-block CLMM add_liquidity -> victim swap -> remove_liquidity JIT skim chain omits >= 10-block LP lock, bounded tick spacing, <= 150 bps tick slip cap, integer fee-growth accounting, or min LP floor.

#### VS-V60-014
- **Name**: `MultiTempoAlphaOverhangSurgeToPoolDrainCascadeChain` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-682`
- Multi-tempo burn_alpha -> recycle_alpha -> remove_stake_limit cascade permits > 15000 bps overhang, > 1000 bps/tempo velocity drain, < 1000 TAO reserve floor, < 360-block cooldown, or nonzero drift.

#### VS-V60-015
- **Name**: `MevShieldEncryptedMempoolToUtilityBatchStraddleChain` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-362`
- Cross-pallet mev_shield::submit_encrypted -> Utility::batch_all tempo-straddle chain allows non-atomic batch, > 0.01 TAO tip MEV, nesting > 2, > 16 calls, or cross-tempo straddling.

#### VS-V60-016
- **Name**: `EvmAssociateKeyToStakingPrecompileV2SpoofChain` | **Severity**: `CRITICAL` (`9.8`) | **CWE**: `CWE-345`
- Cross-VM associate_evm_key -> StakingPrecompileV2 (0x0805) chain omits blake2b_256(b'evm:'||H160) map, DELEGATECALL block, chain_id==964 lock, 10^9 wei-to-rao exactness, or EIP-712 sig.

#### VS-V60-017
- **Name**: `EvmMetagraphOracleReadToStakingPrecompileFlashArbChain` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-682`
- Cross-VM MetagraphPrecompile (0x0802) -> StakingPrecompileV2 (0x0805) -> evm::withdraw flash-arb chain skips EMA oracle, cross-VM reentrancy mutex, <= 8 batch calls, <= 150 bps slip, or k-check.

#### VS-V60-018
- **Name**: `EvmSubnetPrecompileToNeuronPrecompileTakeoverChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- Cross-VM SubnetPrecompile (0x0803) -> NeuronPrecompile (0x0804) takeover chain omits owner H160 origin proof, STATICCALL write block, >= 7200-block timelock, <= 256 weight cap, or chain_id==964.

#### VS-V60-019
- **Name**: `EvmEdSr25519VerifyMalleabilityToCrossVmWithdrawChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-347`
- Cross-VM Ed25519Verify (0x0402) / Sr25519Verify (0x0403) -> evm::withdraw chain permits malleable scalar >= L, > 4096 B msg DoS, missing EIP-155 chain_id==964, nonce replay, or wei dust.

#### VS-V60-020
- **Name**: `EvmPrecompileBatchGasStipendToMetagraphAmplificationChain` | **Severity**: `HIGH` (`9.0`) | **CWE**: `CWE-400`
- Nested 0x0802/0x0804/0x0805 EVM precompile multicall chain omits gas-stipend cap, <= 256 metagraph page bound, <= 8 call depth, weight-to-gas metering, or OOG atomic rollback.

#### VS-V60-021
- **Name**: `AdminFreezeWindowBypassToDissolveNetworkEscrowChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- Cross-pallet admin_freeze_window -> dissolve_network -> pallet_crowdloan chain weakens >= 7200-block freeze, allows mutable beneficiary, non-pro-rata sweep, < 0.1 TAO floor, or unrefunded dissolve.

#### VS-V60-022
- **Name**: `PowBurnedRegisterSpamToImmunityEvictionSqueezeChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-400`
- Cross-extrinsic pow_register + burned_register -> UID pruning chain weakens >= 0.1 TAO burn floor, allows > 3 regs/interval, < 5000-block immunity, skips difficulty adj, or violates lowest-score prune.

#### VS-V60-023
- **Name**: `AxonPrometheusSsrfToEpistulaDendriteReplayChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-918`
- Cross-layer serve_axon / serve_prometheus -> Epistula v2 / Dendrite RPC chain accepts non-global SSRF IPs, port < 1024, > 8000 ms drift, missing Epistula sig/nonce dedup, or > 4 MiB stream.

#### VS-V60-024
- **Name**: `SafeModeTxPauseToDrandBacklogWithholdingChain` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-284`
- Cross-pallet pallet_safe_mode / pallet_tx_pause -> pallet_drand -> CRv3 reveal chain blocks reveal allowlist, exceeds 720-block pause, > 64 backlog depth, skips gap stall check, or drops slashing.

#### VS-V60-025
- **Name**: `SenateVetoBypassToOwnerCutAndStartCallHijackChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- Cross-pallet Senate fast-track -> SubnetOwnerCut hike -> start_call chain omits >= 6667 bps quorum, Triumvirate veto cosign, <= 1800 bps owner cut, >= 1440-block review, or tempo-boundary sync.

#### VS-V70-001
- **Name**: `BittensorAddStakeUnboundedSlippageAndPartialFill` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-682`
- Real Bittensor add_stake / add_stake_limit call allows partial fill or omits safe_staking, rate_tolerance/limit_price slippage bound, or wait_for_finalization.

#### VS-V70-002
- **Name**: `BittensorUnstakeAndRemoveStakeDrainWithoutFloor` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- Real Bittensor unstake / remove_stake_limit call omits safe_staking, limit_price/rate_tolerance floor, pool solvency guard, or wait_for_finalization.

#### VS-V70-003
- **Name**: `BittensorMoveTransferSwapStakeMissingCooldownAndDriftCheck` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-362`
- Real Bittensor move_stake / transfer_stake / swap_stake call allows partial fill or omits rate_tolerance, dual-pool integer rao conservation, or finalization.

#### VS-V70-004
- **Name**: `BittensorDelegateTakeAndChildkeyProportionUnbounded` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-269`
- Real Bittensor set_children / set_childkey_take / increase_take call omits u16 (65535) proportion cap, self/cycle DAG check, take ceiling, or finalization.

#### VS-V70-005
- **Name**: `BittensorRootRegisterAndAutoStakeClaimUnchecked` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-284`
- Real Bittensor root_register / set_root_claim_type / set_auto_stake / recycle_alpha call omits dust floor, RootClaimType validation, or wait_for_finalization.

#### VS-V70-006
- **Name**: `BittensorSetWeightsPlaintextBypassingCommitReveal` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-362`
- Real Bittensor subtensor.set_weights call sets plaintext weights with version_key=0 or omits commit_reveal_weights_enabled, max_weight_limit, or finalization.

#### VS-V70-007
- **Name**: `BittensorCommitWeightsWeakSaltOrMissingVersionKey` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-330`
- Real Bittensor commit_weights / commit_crv3_weights / commit_timelocked_weights call uses weak salt, version_key=0, or omits finalization.

#### VS-V70-008
- **Name**: `BittensorRevealWeightsWindowAndDrandRoundUnchecked` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-347`
- Real Bittensor reveal_weights / reveal_mechanism_weights call omits reveal-window/drand-round check, uids/weights parity, version_key, or finalization.

#### VS-V70-009
- **Name**: `BittensorRootSetWeightsAndMechanismSplitUnnormalized` | **Severity**: `CRITICAL` (`9.3`) | **CWE**: `CWE-682`
- Real Bittensor root_set_weights / set_mechanism_weights call omits finite check (math.isfinite), u16 (65535) normalization, or wait_for_finalization.

#### VS-V70-010
- **Name**: `BittensorMetagraphValidatorPermitAndStakeWeightUnchecked` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-682`
- Real Bittensor metagraph sync / consensus scoring reads metagraph.S or weights without validator_permit filter, kappa >= 32768 check, or zero-stake guard.

#### VS-V70-011
- **Name**: `BittensorColdkeySwapMissingTimelockAndMultisigQuorum` | **Severity**: `CRITICAL` (`9.8`) | **CWE**: `CWE-362`
- Real Subtensor schedule_swap_coldkey / swap_hotkey call omits 36,000-block arbitration delay verification, multisig quorum, or wait_for_finalization.

#### VS-V70-012
- **Name**: `BittensorBurnedAndPowRegisterUnboundedRecycleCost` | **Severity**: `HIGH` (`8.6`) | **CWE**: `CWE-400`
- Real Bittensor burned_register / pow register call omits max_allowed_burn_rao cap, immunity_period check, or wait_for_finalization.

#### VS-V70-013
- **Name**: `BittensorProxyAnnounceUnscopedTypeAndZeroDelay` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-269`
- Real Substrate Proxy add_proxy / announce call grants proxy_type='Any' or delay=0 without Staking scope, >= 360-block delay, or call-hash verification.

#### VS-V70-014
- **Name**: `BittensorUtilityBatchNonAtomicMultiExtrinsic` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-362`
- Real Substrate Utility.batch call executes multi-extrinsic staking/governance calls non-atomically (use batch_all) or omits call-count cap and finalization.

#### VS-V70-015
- **Name**: `BittensorSubnetDissolveAndRegisterNetworkUnchecked` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-284`
- Real Subtensor dissolve_network / register_subnet / start_call omits owner coldkey lock, admin_freeze_window check, lock_cost cap, or finalization.

#### VS-V70-016
- **Name**: `BittensorAxonServePrivateIpOrSsrfEndpoint` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-918`
- Real Bittensor bt.Axon / serve_axon / serve_prometheus binds private/loopback/metadata IP (127.0.0.1, 0.0.0.0, 169.254.169.254) or omits ipaddress.is_global check.

#### VS-V70-017
- **Name**: `BittensorAxonAttachMissingBlacklistAndVerifyFn` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-306`
- Real Bittensor axon.attach(forward_fn=...) omits blacklist_fn or verify_fn (or sets them to None), exposing unauthenticated miner DoS & sybil query drain.

#### VS-V70-018
- **Name**: `BittensorDendriteQueryUnboundedTimeoutAndUnverifiedResponse` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-400`
- Real Bittensor dendrite.forward / dendrite.query omits bounded timeout (<= 30s), deserialize schema guard, or status_code == 200 verification.

#### VS-V70-019
- **Name**: `BittensorEpistulaSignatureAndTimestampReplayBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-294`
- Real Bittensor Epistula v2 header verifier omits Epistula-Timestamp drift clamp, Epistula-Uuid nonce replay cache, or Epistula-Signed-For hotkey binding.

#### VS-V70-020
- **Name**: `BittensorWalletColdkeyMnemonicAndExtrinsicSyncLeak` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-798`
- Real Bittensor sign_and_send_extrinsic / bt.Wallet call disables wait_for_inclusion/wait_for_finalization or passes plaintext coldkey unlock credentials.

#### VS-V70-021
- **Name**: `SubtensorEvmStakingPrecompileWeiRaoRoundingDrift` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-682`
- Real Subtensor EVM StakingPrecompileV2 (0x0805) call omits exact wei % 10**9 == 0 divisibility check, EIP-155 chain_id (964/945), or limit_price cap.

#### VS-V70-022
- **Name**: `SubtensorEvmAssociateKeyMissingSignatureAndChainId` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-345`
- Real Subtensor associate_evm_key call omits EIP-155 chain_id domain separation, block_number freshness window, or ECDSA signature verification.

#### VS-V70-023
- **Name**: `SubtensorEvmMetagraphAndSubnetPrecompileUncheckedStaticcall` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-252`
- Real Subtensor EVM MetagraphPrecompile (0x0802) / SubnetPrecompile (0x0803) / NeuronPrecompile (0x0804) call omits gas cap or return-data validation.

#### VS-V70-024
- **Name**: `SubtensorEvmCryptoPrecompileSignatureMalleability` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-347`
- Real Subtensor EVM Ed25519Verify (0x0402) / Sr25519Verify (0x0403) or evm::withdraw omits canonical scalar check, replay nonce, or non-zero recipient guard.

#### VS-V70-025
- **Name**: `BittensorFloatTaoRaoAccountingAndDtaoDivZeroHazard` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- Real Bittensor staking/dTAO/emission code uses IEEE-754 float arithmetic (float(...) * 1e9 or / on rao) instead of exact integer rao arithmetic.

#### VS-V80-001
- **Name**: `SubtensorSwapAddLiquidityUnboundedTickRangeAndFloatSqrt` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- Real Subtensor Swap::add_liquidity call uses inverted/unbounded tick range, float math.sqrt instead of integer math.isqrt, or wait_for_finalization=False.

#### VS-V80-002
- **Name**: `SubtensorSwapModifyAndRemoveLiquidityZeroMinOutDrain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Real Subtensor Swap::remove_liquidity / modify_position call omits positive min_tao_out_rao/min_alpha_out_rao floor, uses float sqrt math, or skips finalization.

#### VS-V80-003
- **Name**: `SubtensorSwapToggleUserLiquidityAndFeeRateRugpull` | **Severity**: `CRITICAL` (`9.3`) | **CWE**: `CWE-284`
- Real Subtensor Swap::toggle_user_liquidity / set_fee_rate call disables LP withdrawals or raises fee_rate above MAX_SWAP_FEE_U16 without multisig/freeze guard.

#### VS-V80-004
- **Name**: `SubtensorBurnAlphaAndUnstakeAllAlphaUnboundedSlippage` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- Real Subtensor SubtensorModule::burn_alpha call omits max_burn_alpha_rao ceiling, supply conservation verification, or wait_for_finalization=True.

#### VS-V80-005
- **Name**: `SubtensorSwapClaimProtocolFeesAndTickSpacingUnverified` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-682`
- Real Subtensor Swap::claim_protocol_fees call omits exact integer Q64.64 divmod zero-drift reconciliation, coldkey recipient pin, or finalization.

#### VS-V80-006
- **Name**: `SubtensorCrowdloanCreateAndContributeUnboundedCapOrZeroLease` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- Real Subtensor Crowdloan::create / contribute call omits positive cap_rao, min_contribution_rao floor, end_block > current_block check, or finalization.

#### VS-V80-007
- **Name**: `SubtensorCrowdloanFinalizeDissolveAndRefundUnchecked` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-284`
- Real Subtensor Crowdloan::finalize / dissolve / refund call skips raised >= cap / expiry checks, contributor conservation, or wait_for_finalization=True.

#### VS-V80-008
- **Name**: `SubtensorAdminUtilsSudoSetHyperparamsUnconstrained` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- Real Subtensor AdminUtils::sudo_set_* hyperparameter call sets unsafe tempo/immunity/validator bounds, skips freeze window, or omits finalization.

#### VS-V80-009
- **Name**: `SubtensorSafeModeAndTxPauseEmergencyBypass` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-284`
- Real Subtensor SafeMode::enter / TxPause::pause call omits bounded duration_blocks (<= 7200), emergency multisig cosign, or wait_for_finalization=True.

#### VS-V80-010
- **Name**: `SubtensorSenateAndTriumvirateProposalVoteUnchecked` | **Severity**: `CRITICAL` (`9.3`) | **CWE**: `CWE-284`
- Real Subtensor Triumvirate::propose / SenateMembers::vote call uses below-quorum threshold, zero length_bound, unverified proposal_hash, or skips finalization.

#### VS-V80-011
- **Name**: `SubtensorMevShieldSubmitEncryptedWeakNonceOrStaleKey` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-330`
- Real Subtensor MevShield::submit_encrypted call uses non-CSPRNG random.* nonce, stale key_epoch, unverified next_key hash, or wait_for_finalization=False.

#### VS-V80-012
- **Name**: `SubtensorDrandWritePulseUnverifiedBlsBeaconRound` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-347`
- Real Subtensor Drand::write_pulse call skips monotonic round_number > last_round check, 96-byte BLS12-381 quicknet verification, or finalization.

#### VS-V80-013
- **Name**: `SubtensorCommitmentsSetCommitmentUnauthenticatedOrOversized` | **Severity**: `HIGH` (`8.6`) | **CWE**: `CWE-20`
- Real Subtensor Commitments::set_commitment call omits 128-byte payload cap, SHA-256 model digest pin, reveal_blocks bound, or wait_for_finalization=True.

#### VS-V80-014
- **Name**: `SubtensorRegistrySetIdentityAndSubnetIdentityUnverified` | **Severity**: `HIGH` (`8.4`) | **CWE**: `CWE-345`
- Real Subtensor Registry::set_identity / set_subnet_identity call publishes cleartext http:// URL, omits ASCII/length sanitization, or skips finalization.

#### VS-V80-015
- **Name**: `SubtensorCrv3RevealBlockDriftAndMechIdMismatch` | **Severity**: `CRITICAL` (`9.2`) | **CWE**: `CWE-362`
- Real Subtensor commit_crv3_mechanism_weights call uses non-CSPRNG random salt, stale reveal_round, invalid mechid, or wait_for_finalization=False.

#### VS-V80-016
- **Name**: `BittensorAsyncSubtensorUnencryptedWsAndTlsBypass` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-319`
- Real Bittensor AsyncSubtensor / SubstrateInterface client connects over cleartext ws:// or disables TLS verification (ssl=False / verify=False).

#### VS-V80-017
- **Name**: `BittensorSynapseUnsafePickleYamlEvalDeserialization` | **Severity**: `CRITICAL` (`9.8`) | **CWE**: `CWE-502`
- Real Bittensor Synapse payload decoder uses pickle.loads, unsafe yaml.load, torch.load(weights_only=False), or eval/exec on untrusted miner data.

#### VS-V80-018
- **Name**: `BittensorAsyncDendriteUnboundedGatherAndMissingTimeout` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-400`
- Real Bittensor async validator fan-out runs asyncio.gather over miner axons without asyncio.Semaphore concurrency cap, wait_for timeout, or return_exceptions=True.

#### VS-V80-019
- **Name**: `BittensorWalletHardcodedMnemonicOrDevKeypairUri` | **Severity**: `CRITICAL` (`9.9`) | **CWE**: `CWE-798`
- Real Bittensor / Substrate Keypair.create_from_mnemonic or create_from_uri hardcodes BIP-39 words, hex private key, or //Alice dev URI in source.

#### VS-V80-020
- **Name**: `BittensorBtcliShellInjectionAndSwallowedExtrinsicError` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-78`
- Real Bittensor btcli ops automation invokes subprocess(..., shell=True) / os.system or swallows Subtensor extrinsic exceptions via bare except.

#### VS-V80-021
- **Name**: `SubtensorMultisigAsMultiUnverifiedThresholdAndCallHash` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-287`
- Real Subtensor Multisig::as_multi / approve_as_multi call uses threshold < 2, unsorted/duplicate other_signatories, zero max_weight, or skips finalization.

#### VS-V80-022
- **Name**: `SubtensorBalancesTransferAllowDeathExistentialReap` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-682`
- Real Subtensor Balances::transfer_allow_death / subtensor.transfer sets keep_alive=False risking 500-rao existential-deposit coldkey reap and nonce reset.

#### VS-V80-023
- **Name**: `SubtensorEvmAlphaPrecompileAndCallGasUnbounded` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Real Subtensor Frontier EVM AlphaPrecompile (0x0808) / EVM::call omits bounded gas_limit, max_fee_per_gas, EIP-155 chain_id (964/945), or wei % 10**9 check.

#### VS-V80-024
- **Name**: `SubtensorSubtokenErc20BridgeWeiRaoScaleMismatch` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- Real Subtensor Subtoken ERC-20 <-> Substrate Alpha bridge scales 18-dec wei to 9-dec rao via float division (/ 1e18) or omits exact amount_wei % WEI_PER_RAO == 0.

#### VS-V80-025
- **Name**: `SubtensorPendingChildkeyCooldownAndTakeCascadeDrift` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-362`
- Real Subtensor set_pending_childkey_cooldown / get_children_pending transition omits >= 7200-block cooldown, u16 proportion sum <= 65535, or <= 1800 bps cascade take cap.
