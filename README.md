# VeriSubnet V2.4 -- Verifiable Neural Inference Subnet, Strict-CSP Portal, OASIS SARIF CLI & Testnet SCALE Verifier

**HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC)** | **Track 1: Build a Subnet ($11,000)** & **Track 2: Developer Tools & Infrastructure ($3,000)**
**License**: [MIT](LICENSE) | **Author**: Nguyen Quang Huy | **Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`

---

## Judge Quickstart (All Live Verified Artifacts in One Place)

| Judge Artifact | Live Link / Repository Path | Key Verification Pin |
| :--- | :--- | :--- |
| **1. Strict-CSP Unified PoI & V2.4 Portal** | https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/ ([`docs/index.html`](docs/index.html)) | Zero-inline `default-src 'self'`, `0` CDN, `4.89x` O(1) speedup |
| **2. Live Finney Scanner & 41-Finding SARIF UI** | https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif ([`docs/yuma-scanner.html`](docs/yuma-scanner.html)) | Block `#9,800,186`, `128` subnets, `41` SARIF findings (`fa4123b2...`) |
| **3. Hosted 150s Product Demo Video (1080p)** | https://assets.hackquest.io/hackathons/projects/demoVideo/UNNbrVRaxb_lTiMeST9JX.mp4 | `150.0s`, `1920x1080`, `8,284,194 B` (`005da317...`) |
| **4. 10-Slide Judge Pitch Deck (Pure Vector PDF)** | [`deck/verisubnet_v22_bittensor_judge_deck.pdf`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v22_bittensor_judge_deck.pdf) ([`README_PITCH_DECK.md`](README_PITCH_DECK.md)) | `1440x810pt`, `803,316 B` (`4d72e981...`) |
| **5. `verisubnet-audit v2.3.0` Zero-Dep CLI** | [`packages/verisubnet-audit/`](packages/verisubnet-audit/) ([`README_AUDIT_CLI.md`](README_AUDIT_CLI.md)) | `0` PyPI deps, JSON + OASIS SARIF v2.1.0 (`41` findings) + CI `--fail-on` |
| **6. `v2.4.0` Testnet SCALE/RPC Verifier** | [`tools/verisubnet_testnet_onchain.py`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/tools/verisubnet_testnet_onchain.py) ([`README_TESTNET_ONCHAIN.md`](README_TESTNET_ONCHAIN.md)) | `0` PyPI deps, commit `ec5d2976`, live Testnet `#8,740,118` (`specVersion=602`, `d73eca95...`) |
| **7. Finney 128-Subnet Census Figure (300 DPI)** | [`docs/media/fig_yuma_finney_128subnet_census_300dpi.png`](docs/media/fig_yuma_finney_128subnet_census_300dpi.png) | `3600x2100 @ 300 DPI` (`b1e7c4a5...`) |

![VeriSubnet -- Cryptographic Proof-of-Inference, O(1) Anti-Relay & Live Opentensor Yuma Cartel-Risk Scanner](docs/media/cover_verisubnet_v21_1920x1080.png)

> **Honest Deployment & Testnet Scope Disclosure**:
> `read_only_rpc_audit = true`, `local_tcp_multiprocess_verified = true`, `live_testnet_netuid_registered = false`, `live_mainnet_tao_claimed = false`, `fabricated_tx_hashes = 0`.
> All Finney (`#9,800,186`) and Testnet (`#8,737,217`, `#8,738,541`, `#8,740,118`) telemetry was queried via read-only HTTPS JSON-RPC against official Opentensor endpoints (`specVersion=602`), and all multi-process Axon/Dendrite TCP benchmarks ran on real OS subprocesses over localhost TCP. No on-chain extrinsics have been broadcast yet, no dedicated Testnet `NetUID` is registered yet (awaits free `#testnet-faucet` `testTAO` via `tools/verisubnet_testnet_onchain.py --execute-btcli` with verified `0600` local coldkey), and zero mainnet TAO claims are made.

---

## 1. Executive Summary: End-to-End Track 1 + Track 2 Architecture

Decentralized AI inference subnets on Bittensor face **two coupled structural attack surfaces**:

1. **Miner Compute Fraud & Relay Theft (Subnet Layer)**: Dishonest miners skip Transformer layers, tamper logits, or proxy queries to honest miners and re-sign the stolen outputs under their own SS58 hotkey.
2. **Validator Stake Concentration & Yuma Cartel Boundary Risk (Consensus Layer)**: Direct read-only audit of **live Opentensor Finney Block `#9,800,186`** (`specVersion=602`, `128` active subnets with non-zero on-chain `StakeWeight`) reveals that **`83 / 128` (`64.8%`) of active Bittensor subnets currently have `Nakamoto-50 = 1`** (a single validator hotkey controls `> 50%` of `StakeWeight`), **`44 / 128` (`34.4%`)** have `Nakamoto-50 = 2`, and only **`1 / 128` (`0.8%`, `SN61 RedTeam`)** reaches `Nakamoto-50 = 3`. Furthermore, Finney's on-chain `Kappa = 32767` (`0x7fff = 49.999237%`) leaves cartel validator trust at `100.0%` (`0` clipped cells) at an exact `50.00%` stake split, whereas VeriSubnet strict `KAPPA_U16 = 32768` (`0x8000 = 50.000763%`) detects the tie and zeroes cartel validator trust (`0.0%`, `8` clipped cells) with exact **`0`-rao conservation drift**.

**VeriSubnet V2.4 unifies six live-verified components in one clean MIT repository**:
- **V2.0 Verifiable Inference Subnet (`verisubnet/`, `neurons/`)**: Real multi-process HTTP/1.1 TCP Axon/Dendrite neurons (`bittensor-subnet-template` layout), Ed25519 + Substrate SS58 prefix-42 BLAKE2b hotkeys, bit-exact 6-layer quantized `int32`/`int64` Multi-Head Attention + SwiGLU Transformer, hotkey-bound `H_0` + per-layer `salt_l` anti-relay binding (`100%` block rate), Fiat-Shamir `O(1)` single-layer spot-checking (**`4.89x` verification speedup**), RFC-6962 inclusion/consistency audit logs, and CRv3 + fixed-point Yuma (`0.000000 TAO` drain under 28% cartel siege vs `4.592000 TAO` unclipped).
- **V2.2 Live Opentensor Finney Yuma Cartel-Risk Scanner (`verisubnet_live_yuma_scanner.py`, `artifacts/live_opentensor_yuma_audit_snapshot.json`)**: Zero-dependency pure-stdlib Substrate storage auditor (`twox128`, `blake2_128_concat`, `SCALE`, `SS58`, `13/13` SSRF shield, HTTP 3xx disabled) auditing live Finney `SN1..SN128` and `16` flagship subnets (`963,039.5 TAO` pooled).
- **V2.3 Zero-Dep PEP 517 CLI & OASIS SARIF v2.1.0 CI Gate (`packages/verisubnet-audit/`, [`README_AUDIT_CLI.md`](README_AUDIT_CLI.md))**: Installable zero-dependency `verisubnet-audit v2.3.0` CLI computing exact integer HHI (antitrust `0..10,000` bps), Gini, Nakamoto-50/33/Kappa, emitting **`41` deterministic OASIS SARIF v2.1.0 findings** (`15 error / 26 warning` across `VS-YUMA-001..004`, SHA-256 `fa4123b2...`), Markdown reports, `--fail-on` CI gates, and offline `--testnet-dry-run` CRv3/PoI/SS58 checks.
- **V2.3 Publication Figure & 10-Slide Judge Pitch Deck (`docs/media/fig_yuma_finney_128subnet_census_300dpi.png`, `deck/verisubnet_v22_bittensor_judge_deck.pdf`, [`README_PITCH_DECK.md`](README_PITCH_DECK.md))**: Deterministic `300-DPI` (`3600x2100`) Finney census figure (`b1e7c4a5...`) and `1440x810pt` pure-vector 10-slide PDF deck (`4d72e981...`).
- **V2.3 -> V2.4 True Zero-Inline Strict-CSP GitHub Pages Portal (`docs/index.html`, `docs/yuma-scanner.html`, `docs/_headers`)**: Strict `default-src 'self'` zero-inline CSP (`0` inline `<script>`/`<style>`/`style=`/`on*=`, `0` external CDNs, `100%` safe DOM APIs), integrating pure-JS SHA-256 RFC-6962 proofs, 6/6 Attack Lab, BigInt `Kappa=32767 vs 32768` simulator, interactive `41`-finding OASIS SARIF browser explorer (`#sarif`), embedded `300-DPI` Finney figure, hosted `150s` Demo Video, and V2.4 Testnet Verifier quickstart.
- **V2.4 Zero-Dep Bittensor Testnet SCALE/RPC Verifier & Registration Wrapper (`tools/verisubnet_testnet_onchain.py`, [`README_TESTNET_ONCHAIN.md`](README_TESTNET_ONCHAIN.md), commit `ec5d2976`)**: Pure Python 3.10+ stdlib Substrate `xxhash64` / `Twox128` / `Blake2b128Concat` / `Identity(u16_LE)` + SS58 prefix-42 BLAKE2b verifier with exact Bittensor **`56`-byte `Balance=u64`** `System.Account` decoding (`80`-byte fallback), SSRF-hardened HTTPS RPC verified live at **Testnet Block `#8,740,118`** (`specVersion=602`, `total_networks_u16=786`), zero-secret `--env-file` (`0600`/`0400`), pre-exec local `--wallet-path` `0600` coldkey & `coldkeypub.txt` constant-time binding, finite non-negative `--min-burn-tao` guard, and `0` fabricated transaction hashes.

---

## 2. Live On-Chain Opentensor Finney Audit Highlights (`Block #9,800,186`)

![Figure: Bittensor Finney 128-Subnet Decentralization Census & 16 Flagship Subnets Concentration (300 DPI)](docs/media/fig_yuma_finney_128subnet_census_300dpi.png)

Directly queried via read-only HTTPS JSON-RPC against `https://entrypoint-finney.opentensor.ai:443` (`specVersion=602`, block hash `0xc4dedf0fe90244507f3e0156d1642da21bdcbd216608b58479e49395e89e3296`, `TotalNetworks = 144`, dTAO `TaoWeight = 3320413933267719290` / `18.00%`, snapshot SHA-256 `0bfb52dd...`):

### A. Ecosystem-Wide `SN1..SN128` Decentralization Census
- **Active subnets with non-zero on-chain `StakeWeight`**: **`128`**
- **`Nakamoto-50 = 1`**: **`83 / 128` (`64.8%`)** -- unilateral single-validator majority exposure
- **`Nakamoto-50 = 2`**: **`44 / 128` (`34.4%`)** -- 2-validator collusion boundary
- **`Nakamoto-50 = 3`**: **`1 / 128` (`0.8%`)** -- `SN61 RedTeam` (highest observed across `SN1..SN128`)

### B. Audited `16` Flagship Live Subnets (`963,039.5 TAO` Pooled | `9 CRITICAL` / `6 HIGH` / `1 MODERATE` / `0 LOW` | `12/16` HHI `>= 2,500 bps`)

| NetUID | Subnet | Risk Tier | Active Val | Nak-50 | HHI (bps) | Gini | Top-1 Share | Top-3 Share | Pool (TAO) | Top-1 Clipped Drain (40T) |
| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| SN3 | Teutonic | CRITICAL | 3 | 1 | 9982 | 0.6658 | 99.90% | 100.00% | 63,003.1 | 16.400000 TAO (BREACH) |
| SN34 | Yugos | CRITICAL | 7 | 1 | 8352 | 0.8181 | 91.17% | 98.46% | 33,296.4 | 16.400000 TAO (BREACH) |
| SN1 | Apex | CRITICAL | 11 | 1 | 5916 | 0.8123 | 75.76% | 94.03% | 19,816.5 | 16.400000 TAO (BREACH) |
| SN18 | Zeus | CRITICAL | 6 | 1 | 5773 | 0.6777 | 74.42% | 93.45% | 8,113.1 | 16.400000 TAO (BREACH) |
| SN5 | Hone | CRITICAL | 9 | 1 | 5620 | 0.7382 | 73.89% | 90.44% | 32,801.4 | 16.400000 TAO (BREACH) |
| SN51 | lium.io | CRITICAL | 11 | 1 | 4869 | 0.7623 | 68.00% | 87.46% | 186,675.2 | 16.400000 TAO (BREACH) |
| SN21 | AdTAO | CRITICAL | 53 | 1 | 3865 | 0.9327 | 53.24% | 89.64% | 5,925.8 | 16.400000 TAO (BREACH) |
| SN4 | Targon | CRITICAL | 15 | 1 | 3353 | 0.8002 | 50.51% | 89.47% | 128,430.3 | 16.400000 TAO (BREACH) |
| SN13 | Data Universe | CRITICAL | 8 | 1 | 3334 | 0.5566 | 53.93% | 77.11% | 15,326.1 | 16.400000 TAO (BREACH) |
| SN8 | Vanta | HIGH | 14 | 2 | 3142 | 0.7638 | 45.97% | 86.80% | 95,105.2 | 0.000000 TAO (DEFENDED) |
| SN9 | iota | HIGH | 13 | 2 | 3275 | 0.7515 | 45.12% | 87.26% | 54,343.7 | 0.000000 TAO (DEFENDED) |
| SN19 | blockmachine | HIGH | 14 | 2 | 2740 | 0.7271 | 44.57% | 77.76% | 27,405.8 | 0.000000 TAO (DEFENDED) |
| SN56 | Gradients | HIGH | 14 | 2 | 2363 | 0.6926 | 40.18% | 73.60% | 47,028.0 | 0.000000 TAO (DEFENDED) |
| SN64 | Chutes | HIGH | 20 | 2 | 2183 | 0.7781 | 27.99% | 77.86% | 181,049.2 | 0.000000 TAO (DEFENDED) |
| SN44 | Autonomy | HIGH | 14 | 2 | 1867 | 0.6485 | 27.26% | 68.59% | 55,893.6 | 0.000000 TAO (DEFENDED) |
| SN61 | RedTeam | MODERATE | 10 | 3 | 1861 | 0.5067 | 26.50% | 64.72% | 8,826.0 | 0.000000 TAO (DEFENDED) |

### C. Protocol Boundary Finding: On-Chain `Kappa = 32767` vs VeriSubnet Strict `KAPPA_U16 = 32768` (`40` Tempos x `1.000000000 TAO`)

| Cartel Stake Share | Unclipped Drain (TAO) | On-Chain `Kappa=32767` (`49.9992%`) | VeriSubnet `Kappa=32768` (`50.0008%`) | Rao Drift |
| ---: | ---: | :--- | :--- | ---: |
| 28% | 4.592000 | `0.000000 TAO` / `0.0%` cartel trust | `0.000000 TAO` / `0.0%` cartel trust | `0` |
| 49% | 8.036000 | `0.000000 TAO` / `0.0%` cartel trust | `0.000000 TAO` / `0.0%` cartel trust | `0` |
| **50% (Exact Split)** | **8.200000** | **`8.200000 TAO` / `100.0%` trust (`0` clipped)** | **`8.200000 TAO` / `0.0%` trust (`8` clipped)** | **`0`** |
| 51% (Byzantine Majority) | 8.364000 | `16.400000 TAO` / `100.0%` trust | `16.400000 TAO` / `100.0%` trust | `0` |

- **Live Testnet Read-Only RPC Cross-Checks (`https://test.finney.opentensor.ai:443`, `specVersion=602`)**:
  - Block `#8,737,217` (`782` subnets, `21` peers, `53,851` SCALE bytes, receipt `590b4a73...`)
  - Block `#8,738,541` (`784` subnets, snapshot `0bfb52dd...`)
  - Block **`#8,740,118`** (`786` subnets, live `tools/verisubnet_testnet_onchain.py` v2.4.0 `--check-balance` & `--verify-netuid` SCALE storage verification; `live_testnet_netuid_registered = false`)

---

## 3. V2.0 Core Subnet Architecture, Anti-Relay Proofs & Visual Evidence

![Figure 1: 6-Layer Transformer O(1) Proof-of-Inference, RFC-6962 Architecture & Latency](docs/media/fig1_verisubnet_v21_poi_architecture_and_latency_300dpi.png)

| Verified Metric (`artifacts/verisubnet_v2_verification_report.json`) | Measured Value | Cryptographic / Protocol Invariant |
| :--- | :---: | :--- |
| **Honest Multi-Process TCP PoI Queries** | **12 / 12 (100.0%)** | Real OS subprocess HTTP/1.1 TCP + Ed25519 + SS58 |
| **Live TCP Relay Theft Blocked** | **6 / 6 (100.0%)** | `HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED` (`12/12` unit blocks) |
| **Logits Tampering Blocked** | **6 / 6 (100.0%)** | `LOGITS_HEAD_MISMATCH` via `H_6` Merkle binding |
| **TCP / PoI / CRv3 Red-Team Probes Blocked** | **5 / 5 (100.0%)** | `HTTP 401` forged sig, `HTTP 409` replay, `HTTP 403` wrong axon, lazy skip, CRv3 tamper (`17/17` total) |
| **Mean Full 6-Layer Miner Forward (CPU)** | **87.658 ms** | Bit-exact `int32`/`int64` quantized Transformer (`d_model=128`, `4` heads, `d_ff=256`, `seq_len=16`) |
| **Mean Validator `O(1)` Spot-Check (CPU)** | **17.933 ms** | **`4.89x` verification speedup** (`5.91x` in read-only self-test) |
| **40-Tempo Yuma Cartel Drain (28% Stake)** | **0.000000 TAO** | vs `4.592000 TAO` unclipped; `100.0%` honest share; `0`-rao drift (`40,000,000,000` rao) |
| **RFC-6962 Audit Log Root** | `b0d3b24630504f30...` | Inclusion (`Leaf 0`) + consistency (`Mid-6 -> Final-12`) verified in Python & Node.js V8 |

![Figure 2: 6/6 Anti-Relay & Red-Team Attack Defense Matrix (17/17 Blocked)](docs/media/fig2_verisubnet_v21_antirelay_attack_matrix_300dpi.png)

![Figure 3: BigInt Fixed-Point Yuma (kappa=0.50), 0-rao Conservation & Honest Deployment Disclosure](docs/media/fig3_verisubnet_v21_bigint_yuma_and_disclosure_300dpi.png)

---

## 4. Unified Repository Structure & Dependency Transparency

```text
.
|-- README.md                                  # Unified V2.4 Judge Quickstart, benchmarks & verification guide
|-- README_AUDIT_CLI.md                        # verisubnet-audit v2.3.0 PEP 517 CLI & SARIF v2.1.0 docs
|-- README_PITCH_DECK.md                       # 10-slide Judge Pitch Deck PDF & 300-DPI figure specification
|-- README_TESTNET_ONCHAIN.md                  # V2.4 zero-dep Testnet SCALE/RPC verifier & registration docs
|-- LICENSE                                    # MIT License (Nguyen Quang Huy)
|-- pyproject.toml                             # Zero-dep base package + optional [poi] / [bittensor] extras
|-- requirements.txt                           # Optional core PoI deps (numpy, cryptography)
|-- verisubnet_live_yuma_scanner.py            # [0-dep stdlib] Live Finney/Testnet Yuma auditor
|-- verisubnet_v21_explorer_builder.py         # [0-dep stdlib] V2.1 Explorer builder & verifier
|-- testnet_preflight_verifier.py              # [0-dep stdlib] twox128/SCALE/SS58/balance Testnet guard
|-- register_testnet_netuid.sh                 # 1-command fail-closed Bittensor Testnet NetUID kit
|-- packages/
|   `-- verisubnet-audit/                      # [0-dep stdlib] PEP 517 CLI (JSON, OASIS SARIF v2.1.0, MD, dry-run)
|-- tools/
|   `-- verisubnet_testnet_onchain.py          # [0-dep stdlib] V2.4 Testnet SCALE verifier & 0600 wallet wrapper
|-- deck/
|   `-- verisubnet_v22_bittensor_judge_deck.pdf # 10-slide 1440x810pt pure-vector Judge Pitch Deck
|-- verisubnet/                                # V2.0 core subnet package (bittensor-subnet-template layout)
|-- neurons/                                   # Real multi-process HTTP/1.1 TCP Axon & Dendrite neurons
|-- docs/                                      # True Zero-Inline Strict-CSP GitHub Pages Portal ($0 hosting)
|   |-- index.html                             # Unified PoI, RFC-6962, Attack Lab, CLI & V2.4 Testnet Portal
|   |-- yuma-scanner.html                      # Finney Yuma Scanner & Interactive 41-Finding SARIF Explorer
|   |-- explorer-app.js, yuma-scanner-app.js   # Safe DOM-only controllers (0 unsafe sinks, 0 inline code)
|   |-- lib/verisubnet-crypto.js               # Pure-JS FIPS 180-4 SHA-256, RFC-6962, 13/13 SSRF & BigInt Yuma
|   |-- data/v23_portal_data.json              # Pinned telemetry, 41 SARIF findings & Testnet dry-run bundle
|   |-- styles.css, favicon.svg, _headers, .nojekyll
|   `-- media/                                 # 1920x1080 cover + 300-DPI Finney census & technical figures
|-- artifacts/                                 # Pinned cryptographic evidence snapshots & reports
|-- ci/
|   `-- verisubnet-ci.yml                      # Zero-injection CI workflow (kept in ci/ for PAT scope safety)
|-- scripts/                                   # Offline release verifiers, Playwright E2E & local TCP demo scripts
`-- tests/                                     # Clean-room offline unit, cross-runtime V8 & on-chain verifier tests
```

### Dependency Matrix
- **Zero-External-Dependency Core Tools, CLI & Portal (Python 3.10+ stdlib only, `0` `pip install`)**: `packages/verisubnet-audit/`, `tools/verisubnet_testnet_onchain.py`, `verisubnet_live_yuma_scanner.py`, `verisubnet_v21_explorer_builder.py`, `testnet_preflight_verifier.py`, and `docs/` Strict-CSP static web apps.
- **Optional V2.0 Neural PoI & Ed25519 Multi-Process Subnet Extras (`pip install -r requirements.txt` or `pip install -e ".[poi]"`)**: `numpy>=1.24.0` (bit-exact `int32`/`int64` 6-layer Transformer) and `cryptography>=41.0.0` (Ed25519 Axon/Dendrite signing). Optional `bittensor>=8.0.0` enables live `btcli` Testnet/Mainnet registration.

---

## 5. Offline Clean-Room Reproduction & Verification

```bash
# 1. Install & run verisubnet-audit v2.3.0 zero-dep PEP 517 CLI (JSON + 41-finding OASIS SARIF v2.1.0 + dry-run)
python3 -m pip install --no-build-isolation --no-deps ./packages/verisubnet-audit
verisubnet-audit --snapshot artifacts/live_opentensor_yuma_audit_snapshot.json --strict-pins \
  --out-json /tmp/finney_audit.json --out-sarif /tmp/finney_audit.sarif
verisubnet-audit --testnet-dry-run --strict-pins --testnet-receipt artifacts/testnet_rpc_receipt.json

# 2. Run V2.4 zero-dep Testnet SCALE/RPC verifier (offline unit suite + optional live read-only Testnet check)
python3 -O -B -W error -m unittest discover -s tests -p "test_testnet_onchain_*.py" -v
python3 -O -B -W error tools/verisubnet_testnet_onchain.py --dry-run --address <YOUR_SS58_PREFIX42_ADDRESS>

# 3. Verify Strict-CSP GitHub Pages portal, output-path security guards & Node.js V8 SHA-256/BigInt parity
python3 -O -B -W error scripts/verify_v24_pages_sync.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v24_readme_and_pages_sync.py" -v

# 4. Run core V2.0/V2.1/V2.2 verification suite
python3 -O -B -W error scripts/verify_unified_release.py
python3 -O -B -W error -m verisubnet.cli --verify-report artifacts/verisubnet_v2_verification_report.json
```

*(Reference CI workflow is stored at [ci/verisubnet-ci.yml](ci/verisubnet-ci.yml) rather than `.github/workflows/` to maintain compatibility with fine-grained PAT repository mirrors that omit `workflows` write scope.)*
