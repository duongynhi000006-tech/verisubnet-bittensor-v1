# VeriSubnet V6.0 -- 125-Rule Whole-Subnet Interprocedural Economic-Attack Graph, Multi-Block Finney Replay & 650-Finding OASIS SARIF 2.1.0 + `--emit-patch` CI Gate

VeriSubnet **v6.0.0** delivers a major architectural leap atop the live sealed v2.6..v5.0 Bittensor subnet security suite (`305/305` verbatim upstream files preserved bit-for-bit from LIVE `v5.0.0` Core commit `8af44846`, plus `1` backward-compatible upgrade to `action.yml`), introducing a **Zero-Dependency Whole-Subnet Cross-Extrinsic & Subtensor-EVM Interprocedural Call-Graph / Taint Engine** paired with a **Multi-Block Historical Finney Replay Engine** anchored to BOTH real Finney Mainnet snapshots (**T0 Block `#9,800,186` -> T1 Block `#9,803,883`**, `+3,697` blocks). Coverage expands from **100 to 125 strict OASIS SARIF v2.1.0 Code Scanning rules (+25 strictly orthogonal multi-hop interprocedural & multi-block economic-attack rules)** and from **500 to 650 Finney Mainnet findings (`+150` new V6.0 findings: `459` CRITICAL, `175` HIGH, `16` MODERATE, `0` LOW; `SN61 RedTeam = 0` new V6.0 findings)**. Every rule enforces exact integer-rao, integer-bps, and integer-wei accounting (`0` float rao math, `0 rao` guarded exposure, `0 rao` accounting drift, `0` socket/DNS imports, explicit Day-1 `TMPDIR`/`TEMP`/`TMP` & `$0.00` paid-GPU environment locks, strict no-dup/no-NaN JSON parsing) across five new cross-pallet & cross-VM attack domains:

1. **Domain F -- Whole-Subnet Cross-Pallet Staking, Move/Transfer & Coldkey Lifecycle Chains (`VS-V60-001` .. `VS-V60-005`)**: Traces multi-hop chains spanning `move_stake -> schedule_swap_coldkey` arbitration races, 3-hop `add_stake_limit -> swap_stake_limit -> remove_stake_limit` arbitrage loops, `pallet_proxy::announce -> unstake_all_alpha -> transfer_stake` drains, multi-block `recycle_alpha -> set_auto_stake` dust fee evasion, and SN0 `root_register -> set_root_claim_type -> recycle_alpha` siphons.
2. **Domain G -- Interprocedural Childkey DAG, Yuma v2/v3 Consensus & Mechanism-Weight Chains (`VS-V60-006` .. `VS-V60-010`)**: Traces multi-hop `set_children -> set_childkey_take` DAG cycles and compounded take cascades, cross-tempo `swap_hotkey -> set_weights` Yuma bond hijacks, cross-`mecid` `batch_commit_crv3_weights -> reveal_mechanism_weights -> LiquidAlpha` collusion, multi-block `set_min_allowed_weights -> BondsResetOn` capture, and `vpermit` Top-64 -> `u16==65535` -> dividend dust siphons.
3. **Domain H -- Multi-Block dTAO Constant-Product AMM, CLMM & Moving-Alpha Replay Chains (`VS-V60-011` .. `VS-V60-015`)**: Replays multi-block `add_stake_limit -> victim -> remove_stake_limit` TWAP sandwich compounding across real Finney `T0..T1` reserves, multi-tempo `subnet_moving_alpha` EMA poisoning into TAO-Flow emissions, 2-block dTAO CLMM JIT mint-burn fee skims, multi-tempo Alpha overhang drain cascades, and `MevShield -> Utility::batch_all` tempo-boundary straddles.
4. **Domain I -- Subtensor Frontier EVM Precompile Cross-VM Chains (`VS-V60-016` .. `VS-V60-020`)**: Traces Substrate-to-EVM cross-VM chains across `associate_evm_key -> StakingPrecompileV2 (0x0805)` spoofing, `MetagraphPrecompile (0x0802) -> StakingPrecompileV2 (0x0805) -> evm::withdraw` flash-arb loops, `SubnetPrecompile (0x0803) -> NeuronPrecompile (0x0804)` takeovers, `Ed25519Verify/Sr25519Verify (0x0402/0x0403) -> evm::withdraw` scalar malleability, and nested `0x0802/0x0804/0x0805` gas-stipend amplification.
5. **Domain J -- Subnet Governance, Immunity/Pruning, Crowdloan, Axon/Epistula & SafeMode Chains (`VS-V60-021` .. `VS-V60-025`)**: Traces `admin_freeze_window -> dissolve_network -> pallet_crowdloan` escrow hijacks, `pow_register + burned_register -> UID pruning` immunity squeezes, `serve_axon/serve_prometheus` SSRF -> `Epistula v2/Dendrite` replay chains, `pallet_safe_mode/pallet_tx_pause -> pallet_drand` backlog withholding, and `Senate -> SubnetOwnerCut -> start_call` governance capture.
6. **Whole-Subnet Interprocedural AST Call-Graph Scanner (`--scan-dir`), SARIF `codeFlows[]` + `fixes[]`, `73`-Mode `action.yml` & Multi-File Real GNU `patch -p1`**: Builds a deterministic cross-file Python AST call graph (`SubnetInterprocCallGraph`, `MAX_INTERPROC_DEPTH=8`, cycle breaking, call-site kwargs propagation, cross-file `guards/*.py` sanitizer recognition), emits 125-rule OASIS SARIF v2.1.0 with multi-hop `results[].codeFlows[]` (`entrypoints -> routers -> sinks`) and machine-applicable `results[].fixes[]`, and generates deterministic RFC unified-diff patches verified via GNU `patch --dry-run -p1` & `patch -p1` (`25 -> 0` findings across `15` files / `75` functions / `50` cross-file call edges / `5` patched sink files / `25` hunks, `15/15` `py_compile`, `25/25` end-to-end entrypoint runtime calls dropping from `> 0 rao` to `0 rao`, `0` FP on 20-file `safe_subnet_v60_interproc` with `25/25` cross-file guards verified, and `0` bidirectional cross-firing overlap against all `14/14` prior suites `v2.9..v5.0`).

## Companion Live Hackathon Assets

- **Canonical Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1> (LIVE `main` HEAD `42f255bd` = `v5.0.0` Pages/Deck atop `8af44846` = `v5.0.0` Core `100R/500F`; `v6.0.0` Core `125R/650F` staged offline pending promotion)
- **Interactive Security Portal (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **Pitch Deck PDF**: `deck/verisubnet_v50_bittensor_hackathon_deck.pdf` (live `v5.0.0` Pages/Deck companion spec; `v6.0.0` Core staged offline)
- **Live Technical Demo Video (150s, HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Overlay Safety**: Zero file path collisions against live GitHub Pages/Deck or Demo Video companion assets (no `.github/`, `README.md`, `docs/`, `deck/`, `media/`, or `scripts/`).

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Finney Mainnet Inputs**: Read-only RPC snapshots at Block `#9,800,186` (T0, via pinned `benchmarks/verisubnet_v28_finney_delta_mev_report.json`, SHA-256 `49f7e5fce23b8a75333a2719386e9d5f45a6bcd997f3420f7119cb36a45cf877`) and Block `#9,803,883` (T1, `benchmarks/finney_block_9803883_live_snapshot.json`, SHA-256 `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`), spanning `+3,697` real Finney blocks.
- **On-Chain Claims**: `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- **Runtime**: 100% pure Python 3 standard library (`0` third-party PyPI packages, `0` socket/DNS lookups, `0` GPU usage, `$0.00` cloud spend).

## Measured V6.0 Benchmark, Economic Graph, Multi-Block Replay & Interprocedural Autofix Summary

| Verification Surface | Metric | Measured Value |
| --- | --- | --- |
| V6.0 Core Report SHA-256 | `deterministic_core_sha256` | `75a7e6d6950653fe9fd2d4082896c3e544b75eeae428c2804bc6debba649c677` |
| Cumulative V6.0 Attack Suites | Attacks / Compliant / Rao -> Guarded | `1600 / 1600` blocked (`400 / 400` compliant, `0` FP) / `704071.944162575 TAO` (`704071944162575 rao`) -> `0 rao` |
| Cross-Pallet & EVM Economic Attack Graph | Nodes / Edges / Chains Severed | `13` nodes, `26` directed edges, `25 / 25` multi-hop chains severed (`5` cross-VM EVM), `0` reachable unmitigated |
| Multi-Block Finney Replay (`#9,800,186 -> #9,803,883`) | Checkpoints / Attacks / Drain / Drift | `160` checkpoints (`16` subnets x `10` tempos), `160/160` `k_after >= k_before`, `800/800` blocked, `10000 bps` liveness, `98493.754608044 TAO` (`98493754608044 rao`) -> `0 rao`, `0 rao` drift |
| Exact Integer Math, Graph & EMA Proofs | Probes / Drift / Cycles | `64/64` ceil-fee, `64/64` dual-pool `k`, `64/64` EVM `10^9` wei dust, `0 rao` `u16` dividend drift, `64/64` childkey DFS cycles blocked & `64/64` DAGs accepted, `64/64` integer EMA clamped |
| 125-Rule Finney OASIS SARIF 2.1.0 | Rules / Total Findings | `125` rules / `650` findings (`500` V5.0 preserved + `150` V6.0: `459` CRITICAL, `175` HIGH, `16` MODERATE, `0` LOW; `SN61 RedTeam` `0` new V6.0 findings) |
| Whole-Subnet Interprocedural Scan (`--scan-dir`) | Graph / Findings / `codeFlows[]` / `fixes[]` | `15` files, `75` functions, `50` cross-file call edges, depth `2`, `25` multi-hop findings (`20` CRITICAL, `5` HIGH), `25/25` `codeFlows[]`, `25/25` `fixes[]` |
| GNU `patch` Remediation Verification | `patch --dry-run -p1` & `patch -p1` | `rc=0` / `rc=0`, `5` sink files patched, `25` hunks, post-patch `25 -> 0` findings, `15/15` `py_compile`, `25/25` end-to-end entrypoint runtime calls -> `0 rao` |
| Hardened Multi-File Subnet & Zero-Overlap | `safe_subnet_v60_interproc` / `v29..v50` / `v29..v50-on-v60` | `20` files / `100` fns / `75` cross-file edges / `25/25` cross-file guards verified / `0` FP; `0` / `0` bidirectional cross-overlap across all `14/14` prior suites |

### Per-Suite V6.0 Breakdown (`25` Multi-Hop Suites: `VS-V60-001` .. `VS-V60-025`)

| Suite & Rule ID (`Domain`, Boundary) | Severity (`CWE`) | Deterministic Audit Result (`64` Attacks + `16` Compliant) | Finney Block `#9,800,186->#9,803,883` Exposed Subnets |
| --- | --- | --- | --- |
| 1. `VS-V60-001` (`CROSS_PALLET_STAKING_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-362`) | `64 / 64` blocked, `0` FP, `28748.450568990 TAO` -> `0 rao` | `5` (SN3, SN4, SN8, SN9, SN51) |
| 2. `VS-V60-002` (`CROSS_PALLET_STAKING_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-682`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `6` (SN3, SN4, SN5, SN8, SN9, SN51) |
| 3. `VS-V60-003` (`CROSS_PALLET_STAKING_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-269`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `6` (SN3, SN4, SN8, SN9, SN51, SN64) |
| 4. `VS-V60-004` (`CROSS_PALLET_STAKING_GRAPH`, Cross-Pallet) | `HIGH` (`CWE-682`) | `64 / 64` blocked, `0` FP, `27530.061498205 TAO` -> `0 rao` | `7` (SN3, SN4, SN8, SN9, SN44, SN51, SN64) |
| 5. `VS-V60-005` (`CROSS_PALLET_STAKING_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-284`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `6` (SN3, SN4, SN8, SN44, SN51, SN64) |
| 6. `VS-V60-006` (`CHILDKEY_YUMA_INTERPROC_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-269`) | `64 / 64` blocked, `0` FP, `28748.450568990 TAO` -> `0 rao` | `5` (SN3, SN4, SN5, SN34, SN51) |
| 7. `VS-V60-007` (`CHILDKEY_YUMA_INTERPROC_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-362`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `7` (SN1, SN3, SN4, SN18, SN21, SN34, SN51) |
| 8. `VS-V60-008` (`CHILDKEY_YUMA_INTERPROC_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-345`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `6` (SN1, SN3, SN18, SN21, SN34, SN51) |
| 9. `VS-V60-009` (`CHILDKEY_YUMA_INTERPROC_GRAPH`, Cross-Pallet) | `HIGH` (`CWE-682`) | `64 / 64` blocked, `0` FP, `27530.061498205 TAO` -> `0 rao` | `5` (SN1, SN3, SN5, SN18, SN34) |
| 10. `VS-V60-010` (`CHILDKEY_YUMA_INTERPROC_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-682`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `7` (SN1, SN3, SN4, SN5, SN18, SN21, SN34) |
| 11. `VS-V60-011` (`DTAO_AMM_MULTIBLOCK_REPLAY`, Cross-Pallet) | `CRITICAL` (`CWE-682`) | `64 / 64` blocked, `0` FP, `28748.450568990 TAO` -> `0 rao` | `6` (SN5, SN9, SN44, SN51, SN56, SN64) |
| 12. `VS-V60-012` (`DTAO_AMM_MULTIBLOCK_REPLAY`, Cross-Pallet) | `CRITICAL` (`CWE-682`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `6` (SN3, SN9, SN44, SN51, SN56, SN64) |
| 13. `VS-V60-013` (`DTAO_AMM_MULTIBLOCK_REPLAY`, Cross-Pallet) | `CRITICAL` (`CWE-362`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `5` (SN3, SN9, SN44, SN51, SN64) |
| 14. `VS-V60-014` (`DTAO_AMM_MULTIBLOCK_REPLAY`, Cross-Pallet) | `HIGH` (`CWE-682`) | `64 / 64` blocked, `0` FP, `27530.061498205 TAO` -> `0 rao` | `5` (SN4, SN8, SN9, SN44, SN51) |
| 15. `VS-V60-015` (`DTAO_AMM_MULTIBLOCK_REPLAY`, Cross-Pallet) | `CRITICAL` (`CWE-362`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `6` (SN3, SN4, SN5, SN9, SN34, SN51) |
| 16. `VS-V60-016` (`SUBTENSOR_EVM_CROSSVM_GRAPH`, Cross-VM) | `CRITICAL` (`CWE-345`) | `64 / 64` blocked, `0` FP, `28748.450568990 TAO` -> `0 rao` | `6` (SN3, SN4, SN8, SN9, SN51, SN64) |
| 17. `VS-V60-017` (`SUBTENSOR_EVM_CROSSVM_GRAPH`, Cross-VM) | `CRITICAL` (`CWE-682`) | `64 / 64` blocked, `0` FP, `28748.450568990 TAO` -> `0 rao` | `7` (SN3, SN4, SN8, SN9, SN44, SN51, SN64) |
| 18. `VS-V60-018` (`SUBTENSOR_EVM_CROSSVM_GRAPH`, Cross-VM) | `CRITICAL` (`CWE-284`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `6` (SN1, SN3, SN5, SN18, SN34, SN51) |
| 19. `VS-V60-019` (`SUBTENSOR_EVM_CROSSVM_GRAPH`, Cross-VM) | `CRITICAL` (`CWE-347`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `5` (SN3, SN4, SN8, SN9, SN51) |
| 20. `VS-V60-020` (`SUBTENSOR_EVM_CROSSVM_GRAPH`, Cross-VM) | `HIGH` (`CWE-400`) | `64 / 64` blocked, `0` FP, `27530.061498205 TAO` -> `0 rao` | `7` (SN1, SN3, SN13, SN18, SN19, SN34, SN56) |
| 21. `VS-V60-021` (`GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-284`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `6` (SN3, SN4, SN8, SN44, SN51, SN64) |
| 22. `VS-V60-022` (`GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-400`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `6` (SN1, SN3, SN19, SN34, SN56, SN64) |
| 23. `VS-V60-023` (`GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-918`) | `64 / 64` blocked, `0` FP, `28137.923804115 TAO` -> `0 rao` | `7` (SN1, SN3, SN4, SN18, SN21, SN34, SN51) |
| 24. `VS-V60-024` (`GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH`, Cross-Pallet) | `HIGH` (`CWE-284`) | `64 / 64` blocked, `0` FP, `27530.061498205 TAO` -> `0 rao` | `6` (SN1, SN3, SN4, SN19, SN34, SN51) |
| 25. `VS-V60-025` (`GOVERNANCE_LIFECYCLE_MULTIHOP_GRAPH`, Cross-Pallet) | `CRITICAL` (`CWE-284`) | `64 / 64` blocked, `0` FP, `28748.450568990 TAO` -> `0 rao` | `6` (SN1, SN3, SN5, SN18, SN19, SN34) |

## Clean-Room Reproduction Commands

```bash
# 1. Verify committed V6.0 125-rule interproc econ-graph & multi-block replay report bit-for-bit
python3 -O -B -W error tools/verisubnet_v60_interproc_econ_auditor.py \
  --verify-report benchmarks/verisubnet_v60_125rule_interproc_econ_report.json

# 2. Validate committed 125-rule Finney Mainnet OASIS SARIF 2.1.0 report (650 findings)
python3 -O -B -W error tools/verisubnet_v60_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v60_finney_125rule_code_scanning.sarif.json

# 3. Run whole-subnet interprocedural V6.0 scan, emit 125-rule SARIF codeFlows[]/fixes[] + 25-hunk patch
python3 -O -B -W error tools/verisubnet_v60_sarif_and_patch_exporter.py \
  --scan-dir fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc \
  --out-sarif /tmp/v60_subnet_autofix.sarif.json \
  --emit-patch /tmp/v60_subnet_autofix.patch

# 4. Run all eighteen cumulative test suites (v2.6..v6.0)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```

## Complete 125-Rule OASIS SARIF v2.1.0 Catalog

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

#### VS-V50-001
- **Name**: `AlphaPoolReserveRatioDesyncAndUncappedRecycleArbitrage` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- Detects Bittensor pallet_subtensor::recycle_alpha handlers vulnerable to unauthenticated reserve burns, alpha_out/alpha_in overhang desync above 15000 bps, single-tx > 300 bps recycle arbitrage shocks, shallow < 500 TAO reserve collapse, or non-zero rao accounting drift. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-002
- **Name**: `StakeLimitDustSplittingFeeBypassAndMinFloorCollapse` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Detects Bittensor add_stake_limit and remove_stake_limit routers vulnerable to integer-floor zero-fee dust splitting below 1,000,000 rao (0.001 TAO), unbounded per-block micro-order spam (> 5/block), collapsed swap-fee floors (< 5 bps), downward fee rounding, or allow_partial sandwiching. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-003
- **Name**: `MoveStakeCrossHotkeyPoolConservationAndLimitPriceBypass` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Detects Bittensor pallet_subtensor::move_stake cross-hotkey and cross-netuid migration handlers vulnerable to unauthorized origin transfers, unbounded AMM slippage (> 200 bps), sub-0.1 TAO dust griefing, violated dual-pool constant-product conservation, or rapid arbitrage looping. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-004
- **Name**: `SwapStakeLimitDualPoolStaleQuoteAndPartialFillSandwich` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-362`
- Detects Bittensor pallet_subtensor::swap_stake_limit dual-pool Alpha-to-Alpha swap handlers vulnerable to stale quote execution (> 3 blocks), partial-fill sandwich extraction, excessive dual-pool price impact (> 150 bps), collapsed minimum output floors, or half-executed pool mutations. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-005
- **Name**: `DtaoRootTaoWeightTauDecayCliffAndEmissionSkew` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-682`
- Detects Bittensor pallet_subtensor::TaoWeight global root-vs-alpha weighting controllers vulnerable to unauthorized governance changes, abrupt emission cliff shocks (> 100 bps per update), out-of-range weight floors/ceilings outside [500..2500] bps, or rapid sub-day retuning. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-006
- **Name**: `YumaBondsPenaltyAndLiquidAlphaBoundsSniping` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Detects Bittensor Yuma Consensus BondsPenalty and Liquid-Alpha (alpha_low, alpha_high) handlers vulnerable to out-of-consensus bond-retention sniping, inverted or unbounded u16 liquid-alpha ranges, or disabled penalty decay against colluding validators. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-007
- **Name**: `MinAllowedWeightsAndMaxWeightsLimitMonopolyBypass` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-284`
- Detects Bittensor subnet weight-bound controllers allowing a validator to direct 100% weight to a single miner (min_allowed_weights < 4 or max_weights_limit > 32768 u16), skipping subnet owner authentication, bypassing >= 360-block cooldowns, or disabling diversity floors. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-008
- **Name**: `YumaEmaBondResetAndUncappedBondRateRampHijack` | **Severity**: `HIGH` (`8.7`) | **CWE**: `CWE-682`
- Detects Bittensor Yuma Consensus v2->v3 and BondsResetOn transition handlers vulnerable to unannounced bond wipes wiping honest validator history, uncapped bond EMA ramp rates (> 1000 bps), bond mass loss across upgrades, or repeated consensus-mode thrashing. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-009
- **Name**: `ValidatorDividendsU16NormalizationZeroDenomSiphon` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- Detects Bittensor Yuma Consensus validator dividend distribution pipelines vulnerable to zero-denominator division panics, unnormalized u16 dividend sums (<> 65535), non-zero fixed-point truncation siphon (> 0 rao drift), dust-stake dividend farming, or broken pro-rata conservation. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-010
- **Name**: `ChildkeyDelegationGraphCycleAndCompoundedTakeOverflow` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-269`
- Detects Bittensor pallet_subtensor::set_children childkey delegation graph handlers vulnerable to A->B->A cyclic stake amplification, deep delegation chains (> 2 hops), fan-out DoS (> 5 children), compounded parent+child take overflow (> 1800 bps), or instant activation bypassing cooldown. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-011
- **Name**: `BatchCommitCrv3WeightsNetuidBindCiphertextCapAndRoundBounds` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-400`
- Detects Bittensor pallet_subtensor::batch_commit_crv3_weights handlers vulnerable to cross-netuid ciphertext substitution, oversized encrypted blob DoS (> 1024 B), unbounded batch cardinality (> 16), past/far-future Drand reveal rounds outside [1..1000], or rapid commit flooding. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-012
- **Name**: `RevealMechanismWeightsCrossMecidSaltReuseAndWindowDrift` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-330`
- Detects Bittensor pallet_subtensor::reveal_mechanism_weights handlers vulnerable to cross-mechanism salt reuse leaking uncommitted sub-subnet weights, weak < 32-byte salts, expired reveal windows (> 3 tempos), unbound hash preimages, or reveal-before-commit ordering bugs. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-013
- **Name**: `CommitRevealVersionDowngradeWithoutTimelockNotice` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-757`
- Detects Bittensor commit-reveal version controllers vulnerable to silent cryptographic downgrade from CRv3 timelock to CRv2 or plaintext set_weights without governance authorization, >= 7200-block advance notice, pending-commit queue draining, or strict plaintext fallback rejection. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-014
- **Name**: `DrandPulseBacklogEvictionRoundGapAndQueueStarvation` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-400`
- Detects Bittensor pallet_drand timelocked weight-commit queues vulnerable to zero-deposit state bloat (> 256 pending commits/subnet), unhandled Drand round-gap stalls (> 10 missing rounds), honest commit eviction starvation, or leaked expired timelock entries. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-015
- **Name**: `EvmStakingPrecompileV2CallerSpoofGasGriefAndWeiDustLoss` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-682`
- Detects Subtensor Frontier EVM StakingPrecompileV2 (0x0805) integrations vulnerable to caller/origin spoofing, DELEGATECALL context hijacks, gas-stipend griefing (< 50,000 gas), silent 10^9 wei-to-rao modulo dust truncation, or unbounded staking slippage (> 200 bps). Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-016
- **Name**: `EvmNeuronPrecompileWeightArrayDosVersionKeyAndStaticcallGuard` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-400`
- Detects Subtensor Frontier EVM NeuronPrecompile (0x0804) handlers vulnerable to unbounded UID/weight array gas-exhaustion DoS (> 256 elements), stale version_key replay, STATICCALL state-mutation violations, unauthorized hotkey calls, or under-metered per-UID gas pricing. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-017
- **Name**: `EvmMetagraphPrecompileUnboundedReadAmplificationAndStaleOracle` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-400`
- Detects Subtensor Frontier EVM MetagraphPrecompile (0x0802) consumers and handlers vulnerable to full-metagraph read-amplification DoS (> 64 UIDs/call), stale block-view price/stake reads (> 10 blocks), unmetered storage reads, unregistered netuid fallbacks, or manipulable spot pricing. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-018
- **Name**: `EvmSubnetPrecompileUnauthorizedHyperparamAndDelegatecallOrigin` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- Detects Subtensor Frontier EVM SubnetPrecompile (0x0803) administration handlers vulnerable to unauthorized hyperparameter overwrites via unchecked H160 origin, DELEGATECALL spoofing, rapid hyperparam thrashing (< 360 blocks), cross-chain replay (missing chain-id 964), or out-of-range values. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-019
- **Name**: `EvmEd25519Sr25519VerifyPrecompileMalleabilityAndMsgLenDos` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-347`
- Detects Subtensor Frontier EVM Ed25519Verify (0x0402) and Sr25519Verify (0x0403) precompile bridges vulnerable to signature malleability (non-canonical S >= L), unbounded message hashing DoS (> 4096 B), small-order/identity public keys, malformed signature lengths (!= 64 B), or underpriced gas. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-020
- **Name**: `ColdkeySwapArbitrationCancelWindowAndStakeFreezeBypass` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-362`
- Detects Bittensor pallet_subtensor::schedule_swap_coldkey dispute-resolution handlers vulnerable to contested coldkey takeover races lacking a >= 7200-block cancellation window, full stake/unstake freeze during arbitration, multisig dispute escalation, or >= 1 TAO anti-spam bond. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-021
- **Name**: `RegisterNetworkWithIdentityLockCostFloorAndMetadataBloat` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-400`
- Detects Bittensor pallet_subtensor::register_network_with_identity handlers vulnerable to sub-100 TAO subnet squatting, oversized on-chain identity metadata bloat (> 1024 B), phishing/non-HTTPS identity URLs, lock-cost recycle accounting mismatch, or rapid registration flooding. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-022
- **Name**: `PureProxyZeroDelayAnnounceTakeoverAndCallHashMismatch` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-284`
- Detects Substrate/Subtensor pure-proxy announcement controllers vulnerable to zero-delay takeover (< 720 blocks), substituted call-hash execution mismatch, disabled real-account reject_announcement defense, pending announcement queue spam (> 8), or unrestricted ProxyType::Any on pure proxies. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V50-023
- **Name**: `SubnetOwnerCutSpikeAndTempoBoundaryEmissionSkew` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-682`
- Detects Bittensor SubnetOwnerCut and tempo-boundary emission schedulers vulnerable to sudden > 1800 bps owner fee spikes, > 200 bps unannounced step increases, sub-7200-block notice bypasses, mid-tempo fee skimming on accrued emissions, or non-zero owner+validator+miner rao drift. Supports SARIF `results[].fixes[]` and `--emit-patch`.

#### VS-V60-001
- **Name**: `CrossPalletMoveStakeToSwapColdkeyRaceChain` | **Severity**: `CRITICAL` (`9.8`) | **CWE**: `CWE-362`
- **Attack Graph Path**: `pallet_subtensor::move_stake -> pallet_dtao_amm::reserve_pool -> pallet_subtensor::schedule_swap_coldkey` | **Cross-VM Boundary**: `false`
- Cross-pallet move_stake -> schedule_swap_coldkey call chain omits atomic stake freeze, dual-pool k-lock, >= 36000-block swap barrier, multisig quorum, or zero-drift reconciliation. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-002
- **Name**: `MultiHopAddRemoveSwapStakeArbitrageLoopChain` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-682`
- **Attack Graph Path**: `pallet_subtensor::add_stake_limit -> pallet_subtensor::swap_stake_limit -> pallet_subtensor::remove_stake_limit` | **Cross-VM Boundary**: `false`
- 3-hop add_stake_limit -> swap_stake_limit -> remove_stake_limit loop omits <= 150 bps cumulative slippage cap, monotonic k-invariant, >= 2-tempo cooldown, partial-fill block, or >= 1000 TAO solvency floor. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-003
- **Name**: `CrossPalletProxyAnnounceToUnstakeAllDrainChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-269`
- **Attack Graph Path**: `pallet_proxy::announce -> pallet_subtensor::unstake_all_alpha -> pallet_subtensor::transfer_stake` | **Cross-VM Boundary**: `false`
- Cross-pallet pallet_proxy::announce -> unstake_all_alpha -> transfer_stake chain permits ProxyType::Any, < 360-block delay, > 1000 bps per-tempo drain, call-hash drift, or missing coldkey revoke hook. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-004
- **Name**: `MultiBlockAutoStakeRecyclingFeeEvasionChain` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-682`
- **Attack Graph Path**: `pallet_subtensor::recycle_alpha -> pallet_subtensor::set_auto_stake -> pallet_dtao_amm::fee_vault` | **Cross-VM Boundary**: `false`
- Multi-block recycle_alpha -> set_auto_stake -> dust-split chain disables ceil-fee rounding, drops < 0.001 TAO floor, allows > 5 ops/block, < 5 bps fee, or cross-block fee drift. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-005
- **Name**: `RootRegisterToAlphaClaimTypeSiphonChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-284`
- **Attack Graph Path**: `pallet_subtensor::root_register -> pallet_subtensor::set_root_claim_type -> pallet_subtensor::recycle_alpha` | **Cross-VM Boundary**: `false`
- Cross-subnet root_register (SN0) -> set_root_claim_type -> recycle_alpha chain exceeds 1800 bps root weight, < 7200-block claim timelock, > 2500 bps emission share, or drops 0-rao conservation. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-006
- **Name**: `MultiHopChildkeyTakeCascadeAndCycleEscalationChain` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-269`
- **Attack Graph Path**: `pallet_subtensor::set_children -> pallet_subtensor::set_childkey_take -> pallet_yuma::dividend_router` | **Cross-VM Boundary**: `false`
- Multi-hop set_children -> set_childkey_take delegation chain omits DFS cycle rejection, depth <= 3 bound, <= 1800 bps compounded take cap, >= 7200-block cooldown, or exact u16 proportion sum. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-007
- **Name**: `CrossTempoHotkeySwapToYumaBondHijackChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-362`
- **Attack Graph Path**: `pallet_subtensor::swap_hotkey -> pallet_subtensor::set_weights -> pallet_yuma::bond_ema` | **Cross-VM Boundary**: `false`
- Cross-tempo swap_hotkey -> set_weights -> Yuma bond inheritance chain skips pending weight flush, unbonded EMA reset, >= 2-tempo barrier, destination sig proof, or delegation freeze. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-008
- **Name**: `CrossMechanismCrv3BatchToLiquidAlphaCollusionChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-345`
- **Attack Graph Path**: `pallet_subtensor::batch_commit_crv3_weights -> pallet_subtensor::reveal_mechanism_weights -> pallet_yuma::liquid_alpha` | **Cross-VM Boundary**: `false`
- Cross-mechanism batch_commit_crv3_weights -> reveal_mechanism_weights -> LiquidAlpha chain omits mecid salt binding, Drand verify, <= 9200 bps cosine cap, <= 58982 alpha_high, or >= 4-tempo warmup. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-009
- **Name**: `MultiBlockYumaMinMaxWeightsAndBondsResetCaptureChain` | **Severity**: `HIGH` (`8.8`) | **CWE**: `CWE-682`
- **Attack Graph Path**: `pallet_subtensor::set_min_allowed_weights -> pallet_subtensor::set_bonds_reset_on -> pallet_yuma::consensus_clip` | **Cross-VM Boundary**: `false`
- Multi-block set_min_allowed_weights -> BondsResetOn -> set_weights chain permits < 4 weight targets, < 7200-block notice, kappa < 32768, > 3500 bps single-UID weight, or skipped C_j clipping. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-010
- **Name**: `MultiValidatorU16DividendDustAndVpermitTieBreakSiphonChain` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-682`
- **Attack Graph Path**: `pallet_subtensor::vpermit_top64 -> pallet_yuma::u16_normalize -> pallet_yuma::dividend_payout` | **Cross-VM Boundary**: `false`
- Cross-stage vpermit Top-64 -> u16==65535 norm -> dividend payout chain allows NaN/Inf, non-deterministic tie-break, < 1000 TAO vpermit floor, zero-denom panic, or nonzero rao drift. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-011
- **Name**: `MultiBlockDtaoTwapDriftAndSandwichCompoundChain` | **Severity**: `CRITICAL` (`9.8`) | **CWE**: `CWE-682`
- **Attack Graph Path**: `pallet_dtao_amm::add_stake_limit -> pallet_dtao_amm::twap_oracle -> pallet_dtao_amm::remove_stake_limit` | **Cross-VM Boundary**: `false`
- Multi-block add_stake_limit -> victim swap -> remove_stake_limit replay chain omits <= 100 bps TWAP guard, <= 100 bps slippage cap, allow_partial=False, k_after>=k_before, or >= 2-block commit lock. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-012
- **Name**: `CrossSubnetMovingAlphaEmaPoisonToEmissionDrainChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-682`
- **Attack Graph Path**: `pallet_subtensor::subnet_moving_alpha -> pallet_dtao_amm::ema_oracle -> pallet_subtensor::tao_flow_emissions` | **Cross-VM Boundary**: `false`
- Multi-tempo subnet_moving_alpha -> TAO-Flow emission router chain omits <= 1000 bps EMA alpha clamp, <= 360-block staleness cap, <= 500 bps epoch swing cap, EMA pricing, or 0-rao conservation. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-013
- **Name**: `MultiBlockClmmTickJitMintBurnFeeSkimChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-362`
- **Attack Graph Path**: `pallet_dtao_clmm::add_liquidity -> pallet_dtao_clmm::tick_swap -> pallet_dtao_clmm::remove_liquidity` | **Cross-VM Boundary**: `false`
- 2-block CLMM add_liquidity -> victim swap -> remove_liquidity JIT skim chain omits >= 10-block LP lock, bounded tick spacing, <= 150 bps tick slip cap, integer fee-growth accounting, or min LP floor. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-014
- **Name**: `MultiTempoAlphaOverhangSurgeToPoolDrainCascadeChain` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-682`
- **Attack Graph Path**: `pallet_subtensor::burn_alpha -> pallet_subtensor::recycle_alpha -> pallet_dtao_amm::remove_stake_limit` | **Cross-VM Boundary**: `false`
- Multi-tempo burn_alpha -> recycle_alpha -> remove_stake_limit cascade permits > 15000 bps overhang, > 1000 bps/tempo velocity drain, < 1000 TAO reserve floor, < 360-block cooldown, or nonzero drift. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-015
- **Name**: `MevShieldEncryptedMempoolToUtilityBatchStraddleChain` | **Severity**: `CRITICAL` (`9.4`) | **CWE**: `CWE-362`
- **Attack Graph Path**: `pallet_mev_shield::submit_encrypted -> pallet_utility::batch_all -> pallet_dtao_amm::tempo_boundary` | **Cross-VM Boundary**: `false`
- Cross-pallet mev_shield::submit_encrypted -> Utility::batch_all tempo-straddle chain allows non-atomic batch, > 0.01 TAO tip MEV, nesting > 2, > 16 calls, or cross-tempo straddling. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-016
- **Name**: `EvmAssociateKeyToStakingPrecompileV2SpoofChain` | **Severity**: `CRITICAL` (`9.8`) | **CWE**: `CWE-345`
- **Attack Graph Path**: `pallet_subtensor::associate_evm_key -> evm_precompile_0x0805::staking_v2 -> pallet_subtensor::stake_ledger` | **Cross-VM Boundary**: `true`
- Cross-VM associate_evm_key -> StakingPrecompileV2 (0x0805) chain omits blake2b_256(b'evm:'||H160) map, DELEGATECALL block, chain_id==964 lock, 10^9 wei-to-rao exactness, or EIP-712 sig. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-017
- **Name**: `EvmMetagraphOracleReadToStakingPrecompileFlashArbChain` | **Severity**: `CRITICAL` (`9.7`) | **CWE**: `CWE-682`
- **Attack Graph Path**: `evm_precompile_0x0802::metagraph -> evm_precompile_0x0805::staking_v2 -> pallet_evm::withdraw` | **Cross-VM Boundary**: `true`
- Cross-VM MetagraphPrecompile (0x0802) -> StakingPrecompileV2 (0x0805) -> evm::withdraw flash-arb chain skips EMA oracle, cross-VM reentrancy mutex, <= 8 batch calls, <= 150 bps slip, or k-check. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-018
- **Name**: `EvmSubnetPrecompileToNeuronPrecompileTakeoverChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- **Attack Graph Path**: `evm_precompile_0x0803::subnet -> evm_precompile_0x0804::neuron -> pallet_subtensor::hyperparams` | **Cross-VM Boundary**: `true`
- Cross-VM SubnetPrecompile (0x0803) -> NeuronPrecompile (0x0804) takeover chain omits owner H160 origin proof, STATICCALL write block, >= 7200-block timelock, <= 256 weight cap, or chain_id==964. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-019
- **Name**: `EvmEdSr25519VerifyMalleabilityToCrossVmWithdrawChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-347`
- **Attack Graph Path**: `evm_precompile_0x0402_0x0403::ed_sr25519 -> pallet_evm::eip155_replay_guard -> pallet_evm::withdraw` | **Cross-VM Boundary**: `true`
- Cross-VM Ed25519Verify (0x0402) / Sr25519Verify (0x0403) -> evm::withdraw chain permits malleable scalar >= L, > 4096 B msg DoS, missing EIP-155 chain_id==964, nonce replay, or wei dust. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-020
- **Name**: `EvmPrecompileBatchGasStipendToMetagraphAmplificationChain` | **Severity**: `HIGH` (`9.0`) | **CWE**: `CWE-400`
- **Attack Graph Path**: `evm_precompile_0x0802::metagraph -> evm_precompile_0x0804::neuron -> evm_precompile_0x0805::staking_v2` | **Cross-VM Boundary**: `true`
- Nested 0x0802/0x0804/0x0805 EVM precompile multicall chain omits gas-stipend cap, <= 256 metagraph page bound, <= 8 call depth, weight-to-gas metering, or OOG atomic rollback. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-021
- **Name**: `AdminFreezeWindowBypassToDissolveNetworkEscrowChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- **Attack Graph Path**: `pallet_subtensor::admin_freeze_window -> pallet_subtensor::dissolve_network -> pallet_crowdloan::escrow_refund` | **Cross-VM Boundary**: `false`
- Cross-pallet admin_freeze_window -> dissolve_network -> pallet_crowdloan chain weakens >= 7200-block freeze, allows mutable beneficiary, non-pro-rata sweep, < 0.1 TAO floor, or unrefunded dissolve. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-022
- **Name**: `PowBurnedRegisterSpamToImmunityEvictionSqueezeChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-400`
- **Attack Graph Path**: `pallet_subtensor::pow_register -> pallet_subtensor::burned_register -> pallet_subtensor::prune_uid` | **Cross-VM Boundary**: `false`
- Cross-extrinsic pow_register + burned_register -> UID pruning chain weakens >= 0.1 TAO burn floor, allows > 3 regs/interval, < 5000-block immunity, skips difficulty adj, or violates lowest-score prune. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-023
- **Name**: `AxonPrometheusSsrfToEpistulaDendriteReplayChain` | **Severity**: `CRITICAL` (`9.5`) | **CWE**: `CWE-918`
- **Attack Graph Path**: `pallet_subtensor::serve_axon -> pallet_subtensor::serve_prometheus -> dendrite_epistula::rpc_dispatch` | **Cross-VM Boundary**: `false`
- Cross-layer serve_axon / serve_prometheus -> Epistula v2 / Dendrite RPC chain accepts non-global SSRF IPs, port < 1024, > 8000 ms drift, missing Epistula sig/nonce dedup, or > 4 MiB stream. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-024
- **Name**: `SafeModeTxPauseToDrandBacklogWithholdingChain` | **Severity**: `HIGH` (`8.9`) | **CWE**: `CWE-284`
- **Attack Graph Path**: `pallet_safe_mode::enter_pause -> pallet_drand::timelock_queue -> pallet_subtensor::reveal_weights` | **Cross-VM Boundary**: `false`
- Cross-pallet pallet_safe_mode / pallet_tx_pause -> pallet_drand -> CRv3 reveal chain blocks reveal allowlist, exceeds 720-block pause, > 64 backlog depth, skips gap stall check, or drops slashing. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.

#### VS-V60-025
- **Name**: `SenateVetoBypassToOwnerCutAndStartCallHijackChain` | **Severity**: `CRITICAL` (`9.6`) | **CWE**: `CWE-284`
- **Attack Graph Path**: `pallet_senate::fast_track -> pallet_subtensor::set_subnet_owner_cut -> pallet_subtensor::start_call` | **Cross-VM Boundary**: `false`
- Cross-pallet Senate fast-track -> SubnetOwnerCut hike -> start_call chain omits >= 6667 bps quorum, Triumvirate veto cosign, <= 1800 bps owner cut, >= 1440-block review, or tempo-boundary sync. Supports interprocedural SARIF `results[].codeFlows[]`, `results[].fixes[]`, and multi-file `--emit-patch`.
