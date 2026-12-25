# VeriSubnet V2.2 -- Verifiable Quantized Neural Inference Subnet, Strict-CSP Explorer & Live Opentensor Yuma Cartel-Risk Scanner

**HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC)** | **Track 1: Build a Subnet ($11,000)** & **Track 2: Developer Tools & Infrastructure ($3,000)**
**License**: [MIT](LICENSE) | **Author**: Nguyen Quang Huy | **Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`

> **Live Interactive GitHub Pages Apps (Strict-CSP, Zero-CDN, `$0` Static Hosting)**:
> 1. **VeriSubnet V2.1 Interactive Subnet Explorer (PoI, RFC-6962, 6/6 Attack Lab, BigInt Yuma)**: https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/ (`docs/index.html`)
> 2. **VeriSubnet V2.2 Live Opentensor Finney Yuma Cartel-Risk Scanner (Block `#9,800,186`)**: https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html (`docs/yuma-scanner.html`)
> 3. **Live Finney Security Audit Report**: [artifacts/LIVE_OPENTENSOR_YUMA_AUDIT_REPORT.md](artifacts/LIVE_OPENTENSOR_YUMA_AUDIT_REPORT.md)

![VeriSubnet V2.2 -- Cryptographic Proof-of-Inference, O(1) Anti-Relay & Live Opentensor Yuma Cartel-Risk Scanner](docs/media/cover_verisubnet_v21_1920x1080.png)

> **Honest Deployment & Scope Disclosure**:
> `read_only_rpc_audit = true`, `local_tcp_multiprocess_verified = true`, `testnet_netuid_registered = false`, `live_mainnet_tao_claimed = false`.
> All Finney (`#9,800,186`) and Testnet (`#8,737,217` / `#8,738,541`) telemetry was queried via read-only HTTPS JSON-RPC against official Opentensor nodes, and all multi-process Axon/Dendrite TCP benchmarks ran on real OS subprocesses over localhost TCP. No on-chain extrinsics are broadcast by this repository, no dedicated Testnet `NetUID` has been registered yet (requires free `#testnet-faucet` `testTAO` via `bash register_testnet_netuid.sh`), and no mainnet TAO claims are made.

---

## 1. Executive Summary: Why VeriSubnet V2.2 Matters to Bittensor

Decentralized AI inference subnets on Bittensor face **two coupled structural attack surfaces**:

1. **Miner Compute Fraud & Relay Theft (Subnet Layer)**: Dishonest miners skip Transformer layers, tamper logits, or proxy queries to honest miners and re-sign the stolen outputs under their own SS58 hotkey.
2. **Validator Stake Concentration & Yuma Cartel Boundary Risk (Consensus Layer)**: Our direct read-only audit of **live Opentensor Finney Block `#9,800,186`** (`specVersion=602`, `128` active subnets with non-zero on-chain `StakeWeight`) reveals that **`83 / 128` (`64.8%`) of active Bittensor subnets currently have `Nakamoto-50 = 1`** (a single validator hotkey controls `> 50%` of `StakeWeight`), **`44 / 128` (`34.4%`)** have `Nakamoto-50 = 2`, and only **`1 / 128` (`0.8%`, `SN61 RedTeam`)** reaches `Nakamoto-50 = 3`. Furthermore, Finney's on-chain `Kappa = 32767` (`0x7fff = 49.999237%`) leaves cartel validator trust at `100.0%` (`0` clipped cells) at an exact `50.00%` stake split, whereas VeriSubnet strict `KAPPA_U16 = 32768` (`0x8000 = 50.000763%`) detects the tie and zeroes cartel validator trust (`0.0%`, `8` clipped cells) with exact **`0`-rao conservation drift**.

**VeriSubnet V2.2 unifies the complete Track 1 + Track 2 solution into one clean, verifiable MIT release**:
- **V2.0 Core Verifiable Inference Subnet (`verisubnet/`, `neurons/`)**: Real multi-process HTTP/1.1 TCP Axon/Dendrite neurons (`bittensor-subnet-template` layout), Ed25519 + Substrate SS58 prefix-42 BLAKE2b hotkeys, bit-exact 6-layer quantized `int32`/`int64` Multi-Head Attention + SwiGLU Transformer, hotkey-bound `delta_0` + per-layer `salt_l` anti-relay binding (`100%` block rate), Fiat-Shamir `O(1)` single-layer spot-checking (**`4.89x` verification speedup**), RFC-6962 inclusion/consistency audit logs, and CRv3 + fixed-point Yuma (`0.000000 TAO` drain under 28% cartel siege vs `4.592000 TAO` unclipped).
- **V2.1 Strict-CSP Interactive Explorer & 1-Click Testnet Kit (`docs/index.html`, `verisubnet_v21_explorer_builder.py`, `testnet_preflight_verifier.py`, `register_testnet_netuid.sh`)**: Zero-dependency pure-stdlib builder & Testnet registration guard (`twox128`, SCALE compact `u32`, SS58 checksums, `testTAO` floor) paired with an in-browser pure-JS FIPS-180-4 SHA-256 RFC-6962 & BigInt Yuma simulator verified bit-for-bit in Node.js V8.
- **V2.2 Live Opentensor Finney Yuma Cartel-Risk Scanner (`verisubnet_live_yuma_scanner.py`, `docs/yuma-scanner.html`, `artifacts/live_opentensor_yuma_audit_snapshot.json`)**: Zero-dependency pure-stdlib Substrate storage auditor (`twox128`, `blake2_128_concat`, `SCALE`, `SS58`, `13/13` SSRF shield, HTTP 3xx disabled) auditing live Finney `SN1..SN128` and `16` flagship subnets (`963,039.5 TAO` pooled).

---

## 2. Live On-Chain Opentensor Finney Audit Highlights (`Block #9,800,186`)

Directly queried via read-only HTTPS JSON-RPC against `https://entrypoint-finney.opentensor.ai:443` (`specVersion=602`, block hash `0xc4dedf0fe90244507f3e0156d1642da21bdcbd216608b58479e49395e89e3296`, `TotalNetworks = 144`, dTAO `TaoWeight = 3320413933267719290` / `18.00%`, snapshot SHA-256 `0bfb52dd...`):

### A. Ecosystem-Wide `SN1..SN128` Decentralization Census
- **Active subnets with non-zero on-chain `StakeWeight`**: **`128`**
- **`Nakamoto-50 = 1`**: **`83 / 128` (`64.8%`)** -- unilateral single-validator majority exposure
- **`Nakamoto-50 = 2`**: **`44 / 128` (`34.4%`)** -- 2-validator collusion boundary
- **`Nakamoto-50 = 3`**: **`1 / 128` (`0.8%`)** -- `SN61 RedTeam` (highest observed across `SN1..SN128`)

### B. Audited `16` Flagship Live Subnets (`963,039.5 TAO` Pooled | `9 CRITICAL` / `6 HIGH` / `1 MODERATE` / `0 LOW`)

| NetUID | Subnet | Risk Tier | Active Val | Nak-50 | Nak-33 | Gini | Top-1 Share | Top-3 Share | Pool (TAO) | Top-1 Clipped Drain (40T) |
| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| SN3 | Teutonic | CRITICAL | 3 | 1 | 1 | 0.6658 | 99.90% | 100.00% | 63,003.1 | 16.400000 TAO (BREACH) |
| SN34 | Yugos | CRITICAL | 7 | 1 | 1 | 0.8181 | 91.17% | 98.46% | 33,296.4 | 16.400000 TAO (BREACH) |
| SN1 | Apex | CRITICAL | 11 | 1 | 1 | 0.8123 | 75.76% | 94.03% | 19,816.5 | 16.400000 TAO (BREACH) |
| SN18 | Zeus | CRITICAL | 6 | 1 | 1 | 0.6777 | 74.42% | 93.45% | 8,113.1 | 16.400000 TAO (BREACH) |
| SN5 | Hone | CRITICAL | 9 | 1 | 1 | 0.7382 | 73.89% | 90.44% | 32,801.4 | 16.400000 TAO (BREACH) |
| SN51 | lium.io | CRITICAL | 11 | 1 | 1 | 0.7623 | 68.00% | 87.46% | 186,675.2 | 16.400000 TAO (BREACH) |
| SN21 | AdTAO | CRITICAL | 53 | 1 | 1 | 0.9327 | 53.24% | 89.64% | 5,925.8 | 16.400000 TAO (BREACH) |
| SN4 | Targon | CRITICAL | 15 | 1 | 1 | 0.8002 | 50.51% | 89.47% | 128,430.3 | 16.400000 TAO (BREACH) |
| SN13 | Data Universe | CRITICAL | 8 | 1 | 1 | 0.5566 | 53.93% | 77.11% | 15,326.1 | 16.400000 TAO (BREACH) |
| SN8 | Vanta | HIGH | 14 | 2 | 1 | 0.7638 | 45.97% | 86.80% | 95,105.2 | 0.000000 TAO (DEFENDED) |
| SN9 | iota | HIGH | 13 | 2 | 1 | 0.7515 | 45.12% | 87.26% | 54,343.7 | 0.000000 TAO (DEFENDED) |
| SN19 | blockmachine | HIGH | 14 | 2 | 1 | 0.7271 | 44.57% | 77.76% | 27,405.8 | 0.000000 TAO (DEFENDED) |
| SN56 | Gradients | HIGH | 14 | 2 | 1 | 0.6926 | 40.18% | 73.60% | 47,028.0 | 0.000000 TAO (DEFENDED) |
| SN64 | Chutes | HIGH | 20 | 2 | 2 | 0.7781 | 27.99% | 77.86% | 181,049.2 | 0.000000 TAO (DEFENDED) |
| SN44 | Autonomy | HIGH | 14 | 2 | 2 | 0.6485 | 27.26% | 68.59% | 55,893.6 | 0.000000 TAO (DEFENDED) |
| SN61 | RedTeam | MODERATE | 10 | 3 | 2 | 0.5067 | 26.50% | 64.72% | 8,826.0 | 0.000000 TAO (DEFENDED) |

### C. Protocol Boundary Finding: On-Chain `Kappa = 32767` vs VeriSubnet Strict `KAPPA_U16 = 32768` (`40` Tempos x `1.000000000 TAO`)

| Cartel Stake Share | Unclipped Drain (TAO) | On-Chain `Kappa=32767` (`49.9992%`) | VeriSubnet `Kappa=32768` (`50.0008%`) | Rao Drift |
| ---: | ---: | :--- | :--- | ---: |
| 28% | 4.592000 | `0.000000 TAO` / `0.0%` cartel trust | `0.000000 TAO` / `0.0%` cartel trust | `0` |
| 49% | 8.036000 | `0.000000 TAO` / `0.0%` cartel trust | `0.000000 TAO` / `0.0%` cartel trust | `0` |
| **50% (Exact Split)** | **8.200000** | **`8.200000 TAO` / `100.0%` trust (`0` clipped)** | **`8.200000 TAO` / `0.0%` trust (`8` clipped)** | **`0`** |
| 51% (Byzantine Majority) | 8.364000 | `16.400000 TAO` / `100.0%` trust | `16.400000 TAO` / `100.0%` trust | `0` |

- **Live Testnet Cross-Checks (`https://test.finney.opentensor.ai:443`, `specVersion=602`)**: Verified at Block `#8,737,217` (`782` subnets, `21` peers, `53,851` SCALE bytes, receipt `590b4a73...`) and Block `#8,738,541` (`784` subnets, snapshot `0bfb52dd...`).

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
|-- README.md                                  # Flagship unified V2.2 release overview & live Pages links
|-- LICENSE                                    # MIT License (Nguyen Quang Huy)
|-- pyproject.toml                             # Zero-dep base package + optional [poi] / [bittensor] extras
|-- requirements.txt                           # Optional core PoI deps (numpy, cryptography)
|-- verisubnet_live_yuma_scanner.py            # [0-dep stdlib] V2.2 live Finney/Testnet Yuma auditor & builder
|-- verisubnet_v21_explorer_builder.py         # [0-dep stdlib] V2.1 strict-CSP Explorer builder & verifier
|-- testnet_preflight_verifier.py              # [0-dep stdlib] twox128/SCALE/SS58/balance Testnet guard
|-- register_testnet_netuid.sh                 # 1-command fail-closed Bittensor Testnet NetUID kit
|-- verisubnet/                                # V2.0 core subnet package (bittensor-subnet-template layout)
|   |-- __init__.py, protocol.py, neural_poi.py, crypto.py, merkle_log.py,
|   `-- yuma_consensus.py, subtensor_rpc.py, explorer.py, cli.py
|-- neurons/                                   # Real multi-process HTTP/1.1 TCP Axon & Dendrite neurons
|   `-- __init__.py, miner.py, validator.py
|-- scripts/
|   |-- verify_unified_release.py              # [0-dep stdlib] Fail-closed unified release & SHA256SUMS auditor
|   |-- run_local_testnet_demo.sh              # 1-command local 4-process TCP E2E demo
|   `-- deploy_testnet_subnet.sh               # 1-command Bittensor Testnet deployment playbook
|-- docs/                                      # Strict-CSP zero-CDN GitHub Pages bundle ($0 hosting)
|   |-- index.html                             # Live App #1: V2.1 Interactive Subnet Explorer
|   |-- yuma-scanner.html                      # Live App #2: V2.2 Live Finney Yuma Cartel-Risk Scanner
|   |-- _headers                               # Strict CSP + nosniff + DENY + no-referrer
|   |-- .nojekyll                              # Static GitHub Pages marker
|   `-- media/                                 # 1920x1080 cover + 3x 300-DPI technical figures
|-- artifacts/                                 # Pinned cryptographic evidence snapshots & reports
|   |-- live_opentensor_yuma_audit_snapshot.json
|   |-- LIVE_OPENTENSOR_YUMA_AUDIT_REPORT.md
|   |-- v2_pinned_manifest.json
|   |-- verisubnet_v2_verification_report.json
|   `-- testnet_rpc_receipt.json
|-- ci/
|   `-- verisubnet-ci.yml                      # Zero-injection CI workflow (kept in ci/ for PAT scope safety)
|-- tests/                                     # Unified 41-test airgapped clean-room test suite
|   |-- test_verisubnet_v2.py                  # 19 tests: crypto, 6L PoI, anti-relay, Yuma, Merkle, live TCP
|   |-- test_verisubnet_v21_explorer.py        # 8 tests: V2.1 manifest, Node V8 SHA-256/BigInt parity, preflight
|   |-- test_verisubnet_v22_yuma_scanner.py    # 6 tests: 13/13 SSRF, 16-subnet Node V8 BigInt parity, INC-01
|   `-- test_verisubnet_v22_unified_release.py # 8 tests: 35 upstream SHA-256 pins, CI, PAT guard, PNG/DPI, CSP
`-- SHA256SUMS.txt                             # Cryptographic SHA-256 manifest over all 42 release files
```

### Dependency Matrix
- **Zero-External-Dependency Core Tools & Dashboards (Python 3.10+ stdlib only, `0` `pip install`)**: `verisubnet_live_yuma_scanner.py`, `verisubnet_v21_explorer_builder.py`, `testnet_preflight_verifier.py`, `scripts/verify_unified_release.py`, `verisubnet/{protocol,merkle_log,yuma_consensus,subtensor_rpc,explorer}.py`, and `docs/{index.html,yuma-scanner.html}`.
- **Optional V2.0 Neural PoI & Ed25519 Multi-Process Subnet Extras (`pip install -r requirements.txt` or `pip install -e ".[poi]"`)**: `numpy>=1.24.0` (bit-exact `int32`/`int64` 6-layer Transformer) and `cryptography>=41.0.0` (Ed25519 Axon/Dendrite signing). Optional `bittensor>=8.0.0` enables live `btcli` Testnet/Mainnet registration.

---

## 5. Offline Clean-Room Reproduction & Verification

```bash
# 1. Verify cryptographic manifest across all 42 release files
sha256sum -c SHA256SUMS.txt

# 2. Run zero-dependency unified release & pinned artifact verifiers (0 writes, 0 pip installs)
python3 -O -B -W error scripts/verify_unified_release.py
python3 -O -B -W error verisubnet_v21_explorer_builder.py --verify-pinned
python3 -O -B -W error verisubnet_live_yuma_scanner.py --verify-pinned
bash register_testnet_netuid.sh --dry-run --offline

# 3. Run zero-dependency V2.1 + V2.2 + Unified Release tests (incl. Node.js V8 SHA-256 & BigInt parity)
python3 -O -B -W error -m unittest -v \
  tests.test_verisubnet_v21_explorer \
  tests.test_verisubnet_v22_yuma_scanner \
  tests.test_verisubnet_v22_unified_release

# 4. Run full unified 41-test suite (requires numpy + cryptography for V2.0 multi-process TCP & PoI)
python3 -O -B -W error -m unittest discover -s tests -p "test_*.py" -v
python3 -O -B -W error -m verisubnet.cli --verify-report artifacts/verisubnet_v2_verification_report.json

# 5. Optional: Run a fresh live read-only Finney + Testnet audit into /tmp (requires internet)
python3 -O -B -W error verisubnet_live_yuma_scanner.py --scan-live --out-snapshot /tmp/live_audit.json
```

*(Reference CI workflow is stored at [ci/verisubnet-ci.yml](ci/verisubnet-ci.yml) rather than `.github/workflows/` to maintain compatibility with fine-grained PAT repository mirrors that omit `workflows` write scope.)*
