# VeriSubnet v8.0.0 — 175-Rule Real-API Bittensor Subtensor & SDK Security Auditor

**HackQuest Bittensor Hackathon ($17,000 USDC)** | **LIVE Core Commit:** `6b9d2f47a0c7cffda3d2bbcd0010e4b124954a1e` | **MIT Open Source**

VeriSubnet **v8.0.0** is a zero-dependency (`100%` pure Python 3.10+ stdlib, `0` PyPI packages, `0` GPU, `$0` cloud spend) security auditor, 5-bit non-bypassable AST-hazard provenance engine (`0x1f`: `EXTRINSIC_DOMAIN_PIN`, `PROTOCOL_INVARIANT`, `EXACT_INTEGER_RAO_MATH`, `AUTHORITY_REPLAY_LOCK`, `AST_HAZARD_FREE`), and OASIS SARIF v2.1.0 CI gate built specifically for Bittensor Subtensor pallets and SDK v9/v10 (`pallet_swap` dTAO V3 CLMM, `Crowdloan`, `AdminUtils`, `SafeMode`, `Triumvirate`, `MevShield`, `Drand`, `Commitments`, `Registry`, `AsyncSubtensor`, `Synapse`, `Keypair`, `btcli`, `Multisig`, `Balances`, and `AlphaPrecompile 0x0808`).

## Live Hackathon Links

- **Canonical Repository**: <https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1>
- **Interactive Strict-CSP Workbench (GitHub Pages)**: <https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/>
- **10-Slide Pure-Vector Pitch Deck**: [`deck/verisubnet_v80_bittensor_hackathon_deck.pdf`](deck/verisubnet_v80_bittensor_hackathon_deck.pdf) (`10` pages, `0` raster XObjects)
- **Technical Demo Video (150s)**: <https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4>
- **Full 175-Rule Technical Reference**: [`README_V80_175RULE_AST_HAZARD_AUDITOR.md`](README_V80_175RULE_AST_HAZARD_AUDITOR.md)

## Verified V8.0 Headline Proof (`LIVE Core 6b9d2f47a0`)

| Metric | Verified Result |
| --- | --- |
| Deterministic Core SHA-256 | `80738e5f5caa1d2ca3989f96dca6d212d34380f80269a175c90b4989b0621b9a` |
| OASIS SARIF v2.1.0 Rules | **`175` Rules** (`150` cumulative v2.6..v7.0 + **`25`** new Real-API V8.0 rules `VS-V80-001..025`) |
| Real Finney Mainnet Findings (`#9,800,186 -> #9,803,883`) | **`1,032` Cumulative Findings** (`745` CRITICAL, `271` HIGH, `16` MODERATE, `0` LOW; **`+203`** new V8.0; **`SN61 RedTeam = 0`**) |
| Non-Bypassable AST-Hazard Provenance | **`8 / 8`** concrete `ast.walk()` detectors gated via Bit 4 (`0x10` -> `0x1f`) |
| Real Finney CLMM Q64.64 Precision Proof | **`16 / 16`** flagship subnets audited — peak **`SN8 = 257` Q64.64 ULPs** drift under IEEE-754 `math.sqrt()` (`0 rao` exact `math.isqrt` drift) |
| Adversarial Economic Guard & GNU Patch | **`1,600 / 1,600`** blocked (`1,122,098.419741105 TAO -> 0 rao`), `400 / 400` compliant (`0` FP); GNU `patch -p1` (`21` hunks / `5` files) **`25 -> 0`** findings (`15/15` `py_compile`) |
| Semantic PR Regression Gate & Offline Tests | `--sarif-diff` exact exit codes **`[0, 1, 0]`**; **`630 / 630` PASS** (`20/20` suites × 2 Pythons in an offline read-only sandbox with `-O -B -W error`) |

## Publication Figures (`300 DPI`)

![VeriSubnet v8.0 175-Rule Coverage & 8/8 AST-Hazard Detectors](media/fig1_verisubnet_v80_175rule_ast_hazards_300dpi.png)

![VeriSubnet v8.0 Real Finney Q64.64 ULP Drift & 1,032 Findings](media/fig2_verisubnet_v80_finney_q64_ulp_1032f_300dpi.png)

## Honest Scope Disclosure (`LOCAL_SIMULATION_BENCHMARK`)

- Finney mainnet metrics are computed offline from pinned read-only RPC snapshots at Block `#9,800,186` (T0) and Block `#9,803,883` (T1, `+3,697` blocks).
- `live_mainnet_tao_claimed = false`, `live_testnet_netuid_registered = false`, `onchain_extrinsics_broadcast = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`, `paid_gpu_usd = 0.0`.
- Strict-CSP GitHub Pages workbench uses `0` external CDNs, `0` external fonts, `0` inline scripts, and `0` inline style attributes.
