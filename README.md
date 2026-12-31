# VeriSubnet v10.0.0 — 225-Rule Capstone Real-API Bittensor Security Auditor

[![Rules](https://img.shields.io/badge/OASIS%20SARIF%202.1.0-225%20Rules-10b981)](#measured-v100-capstone-highlights)
[![Finney](https://img.shields.io/badge/Finney%20Mainnet-1%2C531%20Findings-38bdf8)](#visual-overview-300-dpi-publication-figures)
[![Provenance](https://img.shields.io/badge/Cross--Module%20Engine-7--Bit%200x7f-a78bfa)](#7-bit-non-bypassable-cross-module-provenance-0x7f)
[![Zero Deps](https://img.shields.io/badge/Python%203.10%2B-0%20PyPI%20Deps-f59e0b)](#30-second-judge-quickstart-live-finney-rpc-and-offline-verification)

**VeriSubnet** is a **100% zero-dependency Python standard-library** static security auditor, whole-workspace interprocedural AST + taint + cross-module provenance analyzer, automated GNU `patch` remediation engine, and OASIS SARIF v2.1.0 GitHub Code Scanning gate purpose-built for **Bittensor subnets** (`dTAO AMM`, `Root & Senate Governance`, `Consensus v3 / Yuma`, `Subnet Hyperparameters`, and `Cross-Subnet Axon/Dendrite mTLS`).

- **Live Core Commit (`main`)**: [`88271ba6b7ef`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/commit/88271ba6b7efe57b9f44026a2e9fb3726ea66c14) (`88271ba6b7efe57b9f44026a2e9fb3726ea66c14`)
- **Interactive Strict-CSP Workbench (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **10-Slide Pure-Vector Capstone Pitch Deck (PDF)**: [`deck/verisubnet_v100_bittensor_capstone_deck.pdf`](deck/verisubnet_v100_bittensor_capstone_deck.pdf)
- **180-Second Technical Demo Video (HackQuest v10.0)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/MfVuCVD9dQwBmJO7TgJmk.mp4>
- **Detailed V10.0 Rule Catalog (`225/225` `#### VS-*` anchors)**: [`README_V100_225RULE_AMM_GOVERNANCE_MTLS_AUDITOR.md`](README_V100_225RULE_AMM_GOVERNANCE_MTLS_AUDITOR.md)

---

## 30-Second Judge Quickstart (Live Finney RPC and Offline Verification)

No `pip install`, no Docker image, no wallet keys, and no cloud API tokens required:

```bash
# 1. Query LIVE official Bittensor Finney Mainnet & Testnet read-only HTTPS JSON-RPC
#    (verifies live finalized heads, runtime specVersion, ss58Format=42 & CRv3 timelock math)
python3 -O -B tools/verisubnet_v101_live_finney_quickstart.py --live-rpc

# 2. Verify committed live Finney/Testnet receipt + synced Pages/README completely offline
python3 -O -B tools/verisubnet_v101_live_finney_quickstart.py --verify-snapshot

# 3. Audit any local Bittensor validator/miner Python file in <5ms with zero dependencies
python3 -O -B tools/verisubnet_v101_live_finney_quickstart.py --audit-file path/to/your_subnet_validator.py

# 4. Reproduce the full 225-rule OASIS SARIF v2.1.0 Finney report (1,531 findings) & 353/353 unit tests
python3 -O -B -W error tools/verisubnet_v100_real_api_auditor.py \
  --verify-report benchmarks/verisubnet_v100_225rule_real_api_report.json
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```

---

## Verification Scope and Provenance

- **Read-Only Live Finney & Testnet Anchors**: All on-chain telemetry is collected strictly via read-only HTTPS JSON-RPC from official Bittensor nodes (`entrypoint-finney.opentensor.ai` and `test.finney.opentensor.ai`). The `1,531`-finding Finney census spans finalized blocks `#9,800,186` through `#9,803,883` (`+3,697` blocks across `16` flagship subnets and `128` ecosystem census subnets, `83 / 128` with `Nakamoto-50 == 1`), anchored forward by the committed v10.1 live Finney + Testnet verification receipt in [`benchmarks/verisubnet_v101_live_finney_testnet_receipt.json`](benchmarks/verisubnet_v101_live_finney_testnet_receipt.json).
- **Clear Operational Boundaries**: VeriSubnet is an offline static auditor and read-only chain verifier. It does not claim live mainnet TAO staking, live testnet subnet registration, or broadcast on-chain extrinsics; it reports zero claimed zero-days, zero fabricated transaction hashes, and `$0.00` cloud or GPU spend.
- **Zero-Dependency Engineering Hygiene**: 100% pure Python 3.10+ standard library (`0` third-party PyPI packages, `0` production `assert` statements under `-O`, `0` bare `except` blocks, fail-closed SSRF allowlist on live read-only RPC calls).

---

## Visual Overview (`300 DPI` Publication Figures)

![VeriSubnet v10.0.0 225-Rule Capstone Expansion and 5 Real-API Domains](media/fig1_verisubnet_v100_225rule_7bit_capstone_300dpi.png)

![VeriSubnet v10.0.0 Flagship dTAO AMM Impact and 1,531 Finney Findings Proof](media/fig2_verisubnet_v100_finney_1531f_amm_impact_300dpi.png)

---

## Measured V10.0 Capstone Highlights

| Verification Surface | Metric | Verified Value |
| --- | --- | --- |
| **OASIS SARIF 2.1.0 Rules** | Cumulative / New V10.0 | **`225` Rules** (`200` prior + `25` new `VS-V100-001..025`, `0` synthetic tokens) |
| **Real Finney Mainnet Findings** | `#9,800,186 -> #9,803,883` | **`1,531` Findings** (`1,092` CRIT, `423` HIGH, `16` MOD, `0` LOW; `+249` V10.0, `SN61 = 0`) |
| **7-Bit Cross-Module Engine** | `V100CrossModuleProvenanceMask` | **`0x7f` (`7` bits)** + **`8` new disjoint Python AST hazard detectors** (triple lock `0x70`) |
| **Deterministic Protocol Guards** | Attacks / Compliant / Exposure | **`1,600 / 1,600`** blocked (`100` distinct reasons), **`400 / 400`** compliant (`0` FP), **`1364734.794229656 TAO` -> `0 rao`** (`0 rao` drift) |
| **Flagship dTAO AMM Impact** | `16/16` Flagship Subnets | Peak **`SN21 = 1,440` bps** 1k-TAO impact, **`16/16` `k_preserved = 1`** exact integer conservation |
| **GNU `patch -p1` & `--sarif-diff`** | Whole-Workspace Autofix | `25 -> 0` findings (`25` hunks, `5` files, `15/15` `py_compile`, `25/25` `0x7f` proven); `--sarif-diff [0, 1, 0]` |
| **Offline Sandbox Test Suites** | `v2.6 .. v10.0` Cumulative | **`353 / 353` PASS** (`22` suites, `0` warnings, `0` skips) |

---

## Five New Real-API Bittensor Domains (`VS-V100-001 .. VS-V100-025`)

| Domain | Rule Range | Guard Suite Result | Exposure Guarded | Finney Findings |
| --- | :---: | :---: | :---: | :---: |
| **Domain Z1: dTAO AMM Slippage & LP** | `VS-V100-001..005` | `320 / 320` (`0` FP) | `355,268.18 TAO` -> `0 rao` | `47` |
| **Domain Z2: Root & Senate Timelock** | `VS-V100-006..010` | `320 / 320` (`0` FP) | `261,168.35 TAO` -> `0 rao` | `40` |
| **Domain Z3: Consensus v3 & Yuma Bonds** | `VS-V100-011..015` | `320 / 320` (`0` FP) | `201,376.65 TAO` -> `0 rao` | `53` |
| **Domain Z4: Subnet Hyperparam Bounds** | `VS-V100-016..020` | `320 / 320` (`0` FP) | `264,944.69 TAO` -> `0 rao` | `54` |
| **Domain Z5: Cross-Subnet Axon mTLS** | `VS-V100-021..025` | `320 / 320` (`0` FP) | `281,976.93 TAO` -> `0 rao` | `55` |

---

## 7-Bit Non-Bypassable Cross-Module Provenance (`0x7f`)

Defined in [`tools/verisubnet_v100_provenance_scanner.py`](tools/verisubnet_v100_provenance_scanner.py):

| Bit | Constant | Lock Type | Security Guarantee |
| :---: | --- | :---: | --- |
| Bit `0` (`0x01`) | `PROV_DOMAIN_PIN` | Verified | Subtensor netuid, proposal_hash & cross-subnet target_netuid domain pin |
| Bit `1` (`0x02`) | `PROV_INVARIANT` | Verified | Protocol-specific safety invariant & forbidden vulnerable kwarg rejection |
| Bit `2` (`0x04`) | `PROV_INTEGER_RAO` | Verified | Exact integer rao / bps / u16 (65535) / math.isqrt accounting (0 float) |
| Bit `3` (`0x08`) | `PROV_AUTHORITY_LOCK` | Verified | Senate timelock, supermajority quorum, mTLS cert pin & replay TTL lock |
| Bit `4` (`0x10`) | `PROV_AST_HAZARD_FREE` | **NON-BYPASSABLE** | NON-BYPASSABLE structural AST lock: 0 hits across 8 V10.0 AST detectors |
| Bit `5` (`0x20`) | `PROV_TAINT_CLEAN` | **NON-BYPASSABLE** | NON-BYPASSABLE sanitizer & taint-free provenance lock before sink dispatch |
| Bit `6` (`0x40`) | `PROV_CROSS_MODULE_CHAIN_VERIFIED` | **NON-BYPASSABLE** | NON-BYPASSABLE cross-file call chain (hops >= 1) or cross-file guard module |

---

## Pinned Core Cryptographic Custody Receipts

- **LIVE Core Commit (`main`)**: `88271ba6b7efe57b9f44026a2e9fb3726ea66c14`
- **Core `SHA256SUMS.txt` (`531` files)**: `b4817f57a239b298ab34924d62430a45d00eeab0ad3129ddb5feb3f024a7dbb8`
- **`deterministic_core_sha256`**: `6bb289ded1c53b7d2d93eee6e6ffeff0e0015657d24e73b7f4b8ffe054d69efa`
- **`benchmarks/verisubnet_v100_225rule_real_api_report.json`**: `04e9812b87e627192ab227cb07e7beda11bce2d457efd471bcfef96b545f503f`
- **`benchmarks/verisubnet_v100_finney_225rule_code_scanning.sarif.json`**: `f5d5c43627548cb8e4a429a3b5dbfafcfa8d4bc030a696b82abb40595cabda12`
- **`benchmarks/verisubnet_v100_subnet_autofix_225rule.sarif.json`**: `bceccc06e2b5879b68f0374dd7b740269a8d1375392bf67f40745dd3f6e4843b`
- **`benchmarks/verisubnet_v100_subnet_autofix.patch`**: `cafbd0496e922427e96eaae322392b80f2c40c5cfc27d8dbc0f892b7b7ac223f`
- **Live 180s Demo Video SHA-256 (`MfVuCVD9dQwBmJO7TgJmk.mp4`)**: `cff37b5adc46ee4fa48c7979110e358d3407347b7a3d8328ca50d5c54c827cf7`

---

## Clean-Room Reproduction

```bash
# 1. Verify committed V10.0 225-rule report bit-for-bit
python3 -O -B -W error tools/verisubnet_v100_real_api_auditor.py \
  --verify-report benchmarks/verisubnet_v100_225rule_real_api_report.json

# 2. Validate committed 225-rule Finney Mainnet OASIS SARIF v2.1.0 report (1,531 findings)
python3 -O -B -W error tools/verisubnet_v100_sarif_and_patch_exporter.py \
  --validate-sarif benchmarks/verisubnet_v100_finney_225rule_code_scanning.sarif.json

# 3. Verify v10.1 live Finney/Testnet receipt & synced README/Pages
python3 -O -B -W error tools/verisubnet_v101_live_finney_quickstart.py --verify-snapshot

# 4. Run all cumulative unit test suites (353/353 core + v10.1 quickstart/Pages sync tests)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py" -v
```
