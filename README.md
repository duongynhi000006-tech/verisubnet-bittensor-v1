# VeriSubnet v9.0.0 — 200-Rule Double-Century Real-API Bittensor Security Auditor

[![Rules](https://img.shields.io/badge/OASIS%20SARIF%202.1.0-200%20Rules-10b981)](#measured-v90-double-century-highlights)
[![Finney](https://img.shields.io/badge/Finney%20Mainnet-1%2C282%20Findings-38bdf8)](#visual-overview-300-dpi-publication-figures)
[![Provenance](https://img.shields.io/badge/AST%2BTaint%20Engine-6--Bit%200x3f-a78bfa)](#6-bit-non-bypassable-asttaint-provenance-0x3f)
[![Zero Deps](https://img.shields.io/badge/Python%203.10%2B-0%20PyPI%20Deps-f59e0b)](#clean-room-reproduction)

**VeriSubnet v9.0.0** is a **100% zero-dependency Python standard-library** static security auditor, whole-workspace interprocedural AST+taint analyzer, automated GNU `patch` remediation engine, and OASIS SARIF v2.1.0 GitHub Code Scanning gate purpose-built for **Bittensor subnets** (`Subtensor`, `Subtensor EVM 964/945`, `Cross-Chain Alpha/TAO Bridges`, `Metagraph & Yuma v2`, `Validator Anti-Gaming`, and `Coldkey/Subnet Lifecycle`).

- **Live Core Commit (`main`)**: [`3605b781a439`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/commit/3605b781a439648a69964f5b61c188757aec56f0) (`3605b781a439648a69964f5b61c188757aec56f0`)
- **Interactive Strict-CSP Workbench (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **10-Slide Pure-Vector Pitch Deck (PDF)**: [`deck/verisubnet_v90_bittensor_hackathon_deck.pdf`](deck/verisubnet_v90_bittensor_hackathon_deck.pdf)
- **150-Second Technical Demo Video (HackQuest)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Detailed V9.0 Rule Catalog (`200/200` `#### VS-*` anchors)**: [`README_V90_200RULE_METAGRAPH_EVM_BRIDGE_AUDITOR.md`](README_V90_200RULE_METAGRAPH_EVM_BRIDGE_AUDITOR.md)

---

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- **Benchmark Classification**: `LOCAL_SIMULATION_BENCHMARK`
- **Read-Only Finney Mainnet Anchors**: Block `#9,800,186` (T0) -> Block `#9,803,883` (T1) (`+3,697` real Finney blocks across `16` flagship subnets and `128` ecosystem census subnets, `83 / 128` with `Nakamoto-50 == 1`).
- **Explicit Boundaries**: `live_mainnet_tao_claimed = false` | `live_testnet_netuid_registered = false` | `onchain_extrinsics_broadcast = false` | `claimed_zero_days = 0` | `fabricated_tx_hashes = 0` | `paid_gpu_usd = 0.0`.
- **Runtime Hygiene**: 100% pure Python 3.10+ standard library (`0` PyPI deps, `0` socket/DNS imports, `0` `ast.Assert`, `0` bare `except`, `0` GPU hours, `$0.00` cloud spend).

---

## Visual Overview (`300 DPI` Publication Figures)

![VeriSubnet v9.0.0 200-Rule Double-Century Expansion and 5 Real-API Domains](media/fig1_verisubnet_v90_200rule_ast_taint_300dpi.png)

![VeriSubnet v9.0.0 Flagship u16 Dividend Drift and 1,282 Finney Findings Proof](media/fig2_verisubnet_v90_finney_1282f_u16_drift_300dpi.png)

---

## Measured V9.0 Double-Century Highlights

| Verification Surface | Metric | Verified Value |
| --- | --- | --- |
| **OASIS SARIF 2.1.0 Rules** | Cumulative / New V9.0 | **`200` Rules** (`175` prior + `25` new `VS-V90-001..025`, `0` synthetic tokens) |
| **Real Finney Mainnet Findings** | `#9,800,186 -> #9,803,883` | **`1,282` Findings** (`914` CRIT, `352` HIGH, `16` MOD, `0` LOW; `+250` V9.0, `SN61 = 0`) |
| **6-Bit AST+Taint Provenance** | `V90TaintProvenanceMask` | **`0x3f` (`6` bits)** + **`8` new disjoint Python AST hazard detectors** |
| **Deterministic Protocol Guards** | Attacks / Compliant / Exposure | **`1,600 / 1,600`** blocked (`100` distinct reasons), **`400 / 400`** compliant (`0` FP), **`1346014.666685834 TAO` -> `0 rao`** (`0 rao` drift) |
| **Flagship `u16` Dividend Drift** | `16/16` Flagship Subnets | Peak **`SN21 = 26` ULPs** raw float drift -> **`0` ULPs** exact largest-remainder conservation across all `16/16` |
| **GNU `patch -p1` & `--sarif-diff`** | Whole-Workspace Autofix | `25 -> 0` findings (`25` hunks, `5` files, `15/15` `py_compile`, `25/25` `0x3f` proven); `--sarif-diff [0, 1, 0]` |
| **Offline Sandbox Test Suites** | `v2.6 .. v9.0` Cumulative | **`334 / 334` PASS** (`21` suites, `0` warnings, `0` skips) |

---

## Five New Real-API Bittensor Domains (`VS-V90-001 .. VS-V90-025`)

| Domain | Rule Range | Guard Suite Result | Exposure Guarded | Finney Findings |
| --- | :---: | :---: | :---: | :---: |
| **Domain U: Subtensor EVM Precompiles** | `VS-V90-001..005` | `320 / 320` (`0` FP) | `307,550.90 TAO` -> `0 rao` | `55` |
| **Domain V: Cross-Chain Alpha/TAO Bridge** | `VS-V90-006..010` | `320 / 320` (`0` FP) | `439,646.24 TAO` -> `0 rao` | `49` |
| **Domain W: Metagraph & Yuma v2 Bonds** | `VS-V90-011..015` | `320 / 320` (`0` FP) | `163,161.60 TAO` -> `0 rao` | `55` |
| **Domain X: Validator Scoring Anti-Gaming** | `VS-V90-016..020` | `320 / 320` (`0` FP) | `195,335.61 TAO` -> `0 rao` | `52` |
| **Domain Y: Coldkey Swap & Subnet Ops** | `VS-V90-021..025` | `320 / 320` (`0` FP) | `240,320.32 TAO` -> `0 rao` | `39` |

---

## 6-Bit Non-Bypassable AST+Taint Provenance (`0x3f`)

Defined in [`tools/verisubnet_v90_ast_taint_scanner.py`](tools/verisubnet_v90_ast_taint_scanner.py):

| Bit | Constant | Lock Type | Security Guarantee |
| :---: | --- | :---: | --- |
| Bit `0` (`0x01`) | `PROV_DOMAIN_PIN` | Verified | Subtensor netuid / EVM chain_id (964/945) / bridge / precompile domain pin |
| Bit `1` (`0x02`) | `PROV_INVARIANT` | Verified | Protocol-specific safety invariant & forbidden vulnerable kwarg rejection |
| Bit `2` (`0x04`) | `PROV_INTEGER_RAO` | Verified | Exact integer rao / bps / wei / u16 (65535) arithmetic (0 float math) |
| Bit `3` (`0x08`) | `PROV_AUTHORITY_LOCK` | Verified | Guardian supermajority quorum, replay nullifier, or 2-step SS58 owner lock |
| Bit `4` (`0x10`) | `PROV_AST_HAZARD_FREE` | **NON-BYPASSABLE** | NON-BYPASSABLE structural AST lock: 0 hits across 8 V9.0 AST hazard detectors |
| Bit `5` (`0x20`) | `PROV_TAINT_CLEAN` | **NON-BYPASSABLE** | NON-BYPASSABLE sanitizer & taint-free provenance lock before sink dispatch |

---

## Pinned Core Cryptographic Custody Receipts

- **LIVE Core Commit (`main`)**: `3605b781a439648a69964f5b61c188757aec56f0`
- **Core `SHA256SUMS.txt` (`486` files)**: `61ccdf033f86bfa446a0519876f9243d12f88a851de797138c1dedfb5cc95b84`
- **`deterministic_core_sha256`**: `7184d663357bd7baafd3477ff208a553b732bb8b42dea5882bf7c5237d5ada8f`
- **`benchmarks/verisubnet_v90_200rule_real_api_report.json`**: `ebdf7ba8846ea4e039afa21cc894875b8408cd04495c9b4b91f6e41007f574f8`
- **`benchmarks/verisubnet_v90_finney_200rule_code_scanning.sarif.json`**: `1e78653ba5d33b453d7d358495f89f2aee1c2e2f322c067369e762ace7d797d8`
- **`benchmarks/verisubnet_v90_subnet_autofix_200rule.sarif.json`**: `8a67ae4ed0f033a4abf4cd12e678cae1cba2f020559baa329a7da0282a7eb60e`
- **`benchmarks/verisubnet_v90_subnet_autofix.patch`**: `974066257f973364250b183a2ec61ed31182600327a30a615f848ef7e3ae5a9b`

---

## Clean-Room Reproduction

```bash
# 1. Verify committed V9.0 200-rule report bit-for-bit
python3 -O -B -W error tools/verisubnet_v90_real_api_auditor.py \
  --verify-report benchmarks/verisubnet_v90_200rule_real_api_report.json

# 2. Validate committed 200-rule Finney Mainnet OASIS SARIF v2.1.0 report (1,282 findings)
python3 -O -B -W error tools/verisubnet_v90_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v90_finney_200rule_code_scanning.sarif.json

# 3. Run all 21 cumulative unit test suites (334/334 PASS) + Pages/Deck test suite (8/8 PASS)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
python3 -O -B -W error -m unittest discover -s tests -p "test_v90_pages_and_deck.py" -v
```
