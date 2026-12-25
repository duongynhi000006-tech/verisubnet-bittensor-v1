# VeriSubnet V2.5 -- Verifiable Neural Inference Subnet, Live Multi-Node PoI & SCALE `set_weights` Protocol, Strict-CSP Portal & OASIS SARIF CLI

**HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC)** | **Track 1: Build a Subnet ($11,000)** & **Track 2: Developer Tools & Infrastructure ($3,000)**
**License**: [MIT](LICENSE) | **Author**: Nguyen Quang Huy | **Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`

---

## Judge Quickstart (All Live Verified Artifacts in One Place)

| Judge Artifact | Live Link / Repository Path | Key Verification Pin |
| :--- | :--- | :--- |
| **1. Strict-CSP Unified PoI & V2.5 Portal** | https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/ ([`docs/index.html`](docs/index.html)) | Zero-inline `default-src 'self'`, `0` CDN, `4.89x-9.09x` O(1) speedup |
| **2. Live Finney Scanner & 41-Finding SARIF UI** | https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif ([`docs/yuma-scanner.html`](docs/yuma-scanner.html)) | Block `#9,800,186`, `128` subnets, `41` SARIF findings (`fa4123b2...`) |
| **3. V2.5 Flagship 10-Slide Pitch Deck (PDF)** | [`deck/verisubnet_v25_hackquest_pitch_deck.pdf`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v25_hackquest_pitch_deck.pdf) (companion [`deck/verisubnet_v22_bittensor_judge_deck.pdf`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v22_bittensor_judge_deck.pdf)) | `1440x810pt` pure-vector PDF (`bc1e2934...`), clickable `/URI` links |
| **4. Hosted 150s Product Demo Video (1080p)** | https://assets.hackquest.io/hackathons/projects/demoVideo/UNNbrVRaxb_lTiMeST9JX.mp4 | `150.0s`, `1920x1080`, `8,284,194 B` (`005da317...`) |
| **5. `v2.5.0` Live Validator/Miner Loopback E2E & SCALE `set_weights`** | [`tools/verisubnet_v25_live_e2e_protocol.py`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/tools/verisubnet_v25_live_e2e_protocol.py) ([`README_VALIDATOR_MINER_E2E.md`](README_VALIDATOR_MINER_E2E.md), [`docker-compose.localnet.yml`](docker-compose.localnet.yml)) | `0` PyPI deps, `1` Val + `4` live HTTP miners, hardened `H_0..H_6` PoI, `[65535,62556,59577,0]` (`0` TAO colluder drain), `30 B` SCALE (`98847617...`) |
| **6. `v2.4.0` Testnet SCALE/RPC Verifier** | [`tools/verisubnet_testnet_onchain.py`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/tools/verisubnet_testnet_onchain.py) ([`README_TESTNET_ONCHAIN.md`](README_TESTNET_ONCHAIN.md)) | `0` PyPI deps, live Testnet Block `#8,740,118` (`specVersion=602`, `56B u64` Account, `d73eca95...`) |
| **7. `verisubnet-audit v2.3.0` Zero-Dep CLI** | [`packages/verisubnet-audit/`](packages/verisubnet-audit/) ([`README_AUDIT_CLI.md`](README_AUDIT_CLI.md)) | `0` PyPI deps, JSON + OASIS SARIF v2.1.0 (`41` findings) + CI `--fail-on` |
| **8. V2.5 Publication Figures (300 DPI)** | [`media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png`](media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png) & [`media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png`](media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png) | `3600x2100 @ 300 DPI` (`7a96055f...` & `10dc9705...`) + Finney Census (`b1e7c4a5...`) |

![VeriSubnet -- Cryptographic Proof-of-Inference, O(1) Anti-Relay & Live Opentensor Yuma Cartel-Risk Scanner](docs/media/cover_verisubnet_v21_1920x1080.png)

> **Honest Deployment, Localnet & Testnet Scope Disclosure**:
> `local_loopback_http_e2e_verified = true`, `read_only_rpc_audit = true`, `local_tcp_multiprocess_verified = true`, `live_testnet_netuid_registered = false`, `live_mainnet_tao_claimed = false`, `onchain_extrinsics_broadcast = false`, `fabricated_tx_hashes = 0`.
> All Finney (`#9,800,186`) and Testnet (`#8,737,217`, `#8,738,541`, `#8,740,118`) telemetry was queried via read-only HTTPS JSON-RPC against official Opentensor endpoints (`specVersion=602`), and all V2.0/V2.5 multi-node HTTP/1.1 TCP Validator/Miner protocols ran live over `127.0.0.1` loopback sockets. No on-chain extrinsics have been broadcast yet, no dedicated Testnet `NetUID` is registered yet (awaits free `#testnet-faucet` `testTAO` via `tools/verisubnet_testnet_onchain.py --execute-btcli` with verified `0600` local coldkey), and zero mainnet TAO claims are made.

---

## 1. Executive Summary: End-to-End Track 1 + Track 2 Architecture (V2.5 Flagship)

Decentralized AI inference subnets on Bittensor face **two coupled structural attack surfaces**:

1. **Miner Compute Fraud & Relay Theft (Subnet Layer)**: Dishonest miners skip Transformer layers, tamper logits, or proxy queries over HTTP to honest miners and re-sign stolen outputs under their own SS58 hotkey.
2. **Validator Stake Concentration & Yuma Cartel Boundary Risk (Consensus Layer)**: Direct read-only audit of **live Opentensor Finney Block `#9,800,186`** (`specVersion=602`, `128` active subnets with non-zero on-chain `StakeWeight`) reveals that **`83 / 128` (`64.8%`) of active Bittensor subnets currently have `Nakamoto-50 = 1`**, **`44 / 128` (`34.4%`)** have `Nakamoto-50 = 2`, and only **`1 / 128` (`0.8%`, `SN61 RedTeam`)** reaches `Nakamoto-50 = 3`. Furthermore, Finney's on-chain `Kappa = 32767` (`0x7fff = 49.999237%`) leaves cartel validator trust at `100.0%` (`0` clipped cells) at an exact `50.00%` stake split, whereas VeriSubnet strict `KAPPA_U16 = 32768` (`0x8000 = 50.000763%`) detects the tie and zeroes cartel validator trust (`0.0%`, `8` clipped cells) with exact **`0`-rao conservation drift**.

**VeriSubnet V2.5 unifies seven live-verified components in one clean MIT repository**:
- **V2.5 Zero-Dep Live Multi-Node Validator/Miner Loopback E2E & SCALE `set_weights` Protocol (`tools/verisubnet_v25_crypto_scale.py`, `tools/verisubnet_v25_live_e2e_protocol.py`, `docker-compose.localnet.yml`, [`README_VALIDATOR_MINER_E2E.md`](README_VALIDATOR_MINER_E2E.md))**: Boots **`1` `VeriSubnetValidator` + `4` live HTTP/1.1 loopback `VeriSubnetMinerServer` servers** (`3` honest `UID 0..2` + `1` Sybil/relay colluder `UID 3`) on `127.0.0.1:0` with `0` PyPI deps. Enforces HTTP `401/403/409` red-team checks, hardened **`O(1)` Fiat-Shamir PoI** binding the full commitment chain `H_0 || H_1 || ... || H_6 || logits_sha256` + preimage verification on both `H_6 -> final_state` and `H_{l*-1} -> spot_in` (`9/9` honest queries verified at `8.11x-9.09x` speedup; `3/3` live HTTP relay-theft attacks blocked via hotkey-bound `H_0`), **CRv3 commit-reveal** (`4b3176b4...`), hardened **RFC-6962 inclusion & Epoch-1 (`size=4`) -> Final (`size=12`) consistency proofs** (`a61ab243...`), **fixed-point Yuma (`KAPPA_U16 = 32768`, `0`-rao drift)** converging weights to **`[65535, 62556, 59577, 0]`** (colluder receives **`0` rao / `0.000000 TAO` drain**), exact **`30`-byte Substrate SCALE `SubtensorModule.set_weights`** (`0x0700010010000001000200030010ffff5cf4b9e80000fa00000000000000`), and hardened loopback-only `docker-compose.localnet.yml`.
- **V2.4 Zero-Dep Bittensor Testnet SCALE/RPC Verifier & Registration Wrapper (`tools/verisubnet_testnet_onchain.py`, [`README_TESTNET_ONCHAIN.md`](README_TESTNET_ONCHAIN.md))**: Pure Python 3.10+ stdlib Substrate `xxhash64` / `Twox128` / `Blake2b128Concat` / `Identity(u16_LE)` + SS58 prefix-42 BLAKE2b verifier with exact Bittensor **`56`-byte `Balance=u64`** `System.Account` decoding, verified live read-only at **Testnet Block `#8,740,118`** (`specVersion=602`, `total_networks_u16=786`), `0600` local coldkey & `coldkeypub.txt` constant-time binding, and `0` fabricated TX hashes.
- **V2.3 Zero-Dep PEP 517 CLI & OASIS SARIF v2.1.0 CI Gate (`packages/verisubnet-audit/`, [`README_AUDIT_CLI.md`](README_AUDIT_CLI.md))**: Installable zero-dependency `verisubnet-audit v2.3.0` CLI emitting **`41` deterministic OASIS SARIF v2.1.0 findings** (`15 error / 26 warning` across `VS-YUMA-001..004`, SHA-256 `fa4123b2...`), Markdown reports, `--fail-on` CI gates, and offline `--testnet-dry-run` checks.
- **V2.5 Flagship 10-Slide Pitch Deck & 300-DPI Figures (`deck/verisubnet_v25_hackquest_pitch_deck.pdf`, `media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png`, `media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png`, plus `docs/media/fig_yuma_finney_128subnet_census_300dpi.png` & `deck/verisubnet_v22_bittensor_judge_deck.pdf`)**: Pure-vector `1440x810pt` deck with clickable `/URI` links and three publication-grade `3600x2100` `300-DPI` figures.
- **V2.5 True Zero-Inline Strict-CSP GitHub Pages Portal (`docs/index.html`, `docs/yuma-scanner.html`, `docs/_headers`)**: Strict `default-src 'self'` zero-inline CSP (`0` inline code/styles/handlers, `0` external CDNs), integrating pure-JS SHA-256 RFC-6962 proofs, 6/6 Attack Lab, BigInt `Kappa=32767 vs 32768` simulator, interactive `41`-finding OASIS SARIF browser explorer (`#sarif`), `150s` Demo Video, V2.5 Localnet E2E & SCALE `set_weights`, and V2.4 Testnet Verifier.
- **V2.0 Core Verifiable Inference Subnet (`verisubnet/`, `neurons/`)** & **V2.2 Live Opentensor Finney Yuma Scanner (`verisubnet_live_yuma_scanner.py`)**: Real multi-process Axon/Dendrite TCP neurons (`4.89x` O(1) speedup, `17/17` attacks blocked) + live Finney `SN1..SN128` (`963,039.5 TAO`) cartel concentration audit.

---

## 2. V2.5 Live Multi-Node Loopback Protocol & Colluder Slash Evidence

![Figure 1 (300 DPI): VeriSubnet V2.5 Live 1-Validator + 4-Miner Loopback Protocol & Hardened O(1) Fiat-Shamir PoI](media/fig1_verisubnet_v25_validator_miner_poi_300dpi.png)

![Figure 2 (300 DPI): VeriSubnet V2.5 Yuma Colluder Slash, RFC-6962 Consistency Proof & 30-Byte SCALE set_weights](media/fig2_verisubnet_v25_yuma_colluder_slash_300dpi.png)

| Verified V2.5 Protocol Metric (`tools/verisubnet_v25_live_e2e_protocol.py`) | Measured Value | Cryptographic / Consensus Invariant |
| :--- | :---: | :--- |
| **Live Loopback HTTP Servers (`127.0.0.1:0`, `0` PyPI deps)** | **`1` Val + `4` Miners** | `3` honest (`UID 0..2`) + `1` Sybil/relay colluder (`UID 3`) |
| **Honest PoI Queries & `O(1)` Verification Speedup** | **`9 / 9` (`8.11x-9.09x`)** | Full `H_0 || ... || H_6 || logits_sha256` Fiat-Shamir + `H_6`/`H_{l*-1}` preimages |
| **Live HTTP Relay Theft & Tamper Attacks Blocked** | **`3 / 3` (`100.0%`)** | `HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED` + HTTP `401/403/409` |
| **Converged Bittensor `u16` Weights** | **`[65535, 62556, 59577, 0]`** | Colluder `UID 3` strictly **`0` rao (`0.000000 TAO` drain)**, `0`-rao drift |
| **RFC-6962 Merkle Transparency Log (`0x00`/`0x01`)** | **`a61ab2433614b562...`** | Inclusion (`0` & `3`) + Epoch 1 (`size=4`) -> Final (`size=12`) consistency bound to `leaves[:4]` |
| **CRv3 Commit-Reveal Hash (`BLAKE2b-256`)** | **`4b3176b46cfe68e2...`** | Deterministic timelock window + tamper rejection verified |
| **Substrate SCALE `SubtensorModule.set_weights` (`30 B`)** | `0x0700010010000001000200030010ffff5cf4b9e80000fa00000000000000` | Exact roundtrip encode/decode (`netuid=1`, `version_key=250`) |

---

## 3. Live On-Chain Opentensor Finney Audit Highlights (`Block #9,800,186`)

![Figure: Bittensor Finney 128-Subnet Decentralization Census & 16 Flagship Subnets Concentration (300 DPI)](docs/media/fig_yuma_finney_128subnet_census_300dpi.png)

Directly queried via read-only HTTPS JSON-RPC against `https://entrypoint-finney.opentensor.ai:443` (`specVersion=602`, block hash `0xc4dedf0fe90244507f3e0156d1642da21bdcbd216608b58479e49395e89e3296`, `TotalNetworks = 144`, dTAO `TaoWeight = 18.00%`, snapshot SHA-256 `0bfb52dd...`):

- **Ecosystem `SN1..SN128` Decentralization Census**: **`83 / 128` (`64.8%`)** have `Nakamoto-50 = 1`; **`44 / 128` (`34.4%`)** have `Nakamoto-50 = 2`; only **`1 / 128` (`0.8%`, `SN61 RedTeam`)** reaches `Nakamoto-50 = 3`.
- **Audited `16` Flagship Subnets (`963,039.5 TAO` Pooled)**: `9 CRITICAL` (`SN3, SN34, SN1, SN18, SN5, SN51, SN21, SN4, SN13`) / `6 HIGH` (`SN8, SN9, SN19, SN56, SN64, SN44`) / `1 MODERATE` (`SN61`) / `0 LOW`; `12/16` exceed DOJ/FTC HHI `>= 2,500 bps`; `41` deterministic OASIS SARIF v2.1.0 findings (`15 error / 26 warning`).
- **Protocol Boundary Finding (`Kappa = 32767` vs `32768`)**: At exact `50.00%` stake split, Finney `Kappa=32767` (`49.9992%`) leaves `100.0%` cartel trust (`0` clipped cells), while VeriSubnet strict `KAPPA_U16=32768` (`50.0008%`) clips `8` cells and drops cartel trust to `0.0%` (`0`-rao drift).
- **Live Testnet Read-Only RPC Cross-Checks (`https://test.finney.opentensor.ai:443`, `specVersion=602`)**: Block `#8,737,217` (`782` subnets), Block `#8,738,541` (`784` subnets), and **Block `#8,740,118`** (`786` subnets via `tools/verisubnet_testnet_onchain.py` v2.4.0; `live_testnet_netuid_registered = false`).

---

## 4. Offline Clean-Room Reproduction & Verification

```bash
# 1. Run V2.5 live multi-node loopback E2E (1 Validator + 4 HTTP Miners, 0 PyPI deps, 10/10 unit tests)
python3 -O -B -W error tools/verisubnet_v25_live_e2e_protocol.py \
  --run-local-e2e --epochs 3 --netuid 1 --version-key 250 \
  --out-json /tmp/verisubnet_v25_e2e_receipt.json
python3 -O -B -W error tools/verisubnet_v25_live_e2e_protocol.py --verify-receipt /tmp/verisubnet_v25_e2e_receipt.json
python3 -O -B -W error -m unittest discover -s tests -p "test_v25_*.py" -v

# 2. Install & run verisubnet-audit v2.3.0 zero-dep PEP 517 CLI (JSON + 41-finding OASIS SARIF v2.1.0 + dry-run)
python3 -m pip install --no-build-isolation --no-deps ./packages/verisubnet-audit
verisubnet-audit --snapshot artifacts/live_opentensor_yuma_audit_snapshot.json --strict-pins \
  --out-json /tmp/finney_audit.json --out-sarif /tmp/finney_audit.sarif

# 3. Run V2.4 zero-dep Testnet SCALE/RPC verifier (offline unit suite + optional read-only Testnet check)
python3 -O -B -W error -m unittest discover -s tests -p "test_testnet_onchain_*.py" -v
python3 -O -B -W error tools/verisubnet_testnet_onchain.py --dry-run --address <YOUR_SS58_PREFIX42_ADDRESS>

# 4. Verify V2.5 Strict-CSP Portal, 10-slide Pitch Deck PDF, 300-DPI figures & Node.js V8 SHA-256/BigInt parity
python3 -O -B -W error scripts/verify_v25_flagship_sync.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v25_flagship_deck_and_pages_sync.py" -v

# 5. Optional: launch official Subtensor Localnet on loopback 127.0.0.1:9944
docker compose -f docker-compose.localnet.yml up -d subtensor-localnet
```

*(Reference CI workflow is stored at [ci/verisubnet-ci.yml](ci/verisubnet-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
