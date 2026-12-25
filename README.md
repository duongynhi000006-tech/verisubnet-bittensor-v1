# VeriSubnet V2 -- Bittensor Verifiable Quantized Neural Inference Subnet

**HackQuest 2026 Bittensor Global Hackathon** | **Track 1: Build a Subnet** & **Track 2: Developer Tools & Infrastructure**

VeriSubnet V2 is a real multi-process Bittensor subnet built on the official `opentensor/bittensor-subnet-template` architecture (`verisubnet/`, `neurons/`, `scripts/`, `tests/`). Miners execute a **deterministic quantized 6-layer Multi-Head Self-Attention + SwiGLU Transformer** over real HTTP/1.1 TCP `VeriInferenceSynapse` endpoints, bind every input embedding and layer residual to their SS58 hotkey to defeat relay theft mathematically (`100%` instant block), and commit all layer states into an RFC-6962 Merkle tree verified via **Fiat-Shamir `O(1)` single-layer spot-checking (`4.89x` cheaper verification than full inference)**.

---

## 1. What Changed in V2 (Real-Protocol Upgrade Over V1)

| Capability | VeriSubnet V1 (`522f521d`) | VeriSubnet V2 (This Release) |
| :--- | :--- | :--- |
| **Bittensor Protocol & Transport** | Single-process in-memory Python loop | Real `VeriInferenceSynapse` (`bt.Synapse`-compatible + `bt_header_*`), live multi-process HTTP/1.1 TCP `neurons/miner.py` (Axon) & `neurons/validator.py` (Dendrite) |
| **Neuron Cryptography** | Unsigned mock strings | Real **Ed25519** signing/verification + real Substrate **SS58** (`prefix 42`, BLAKE2b checksum) hotkeys + monotonic anti-replay nonces |
| **Work Function (PoI)** | 6 integer modular multiplications | Real **6-layer quantized Transformer** (`d_model=128`, `4` heads, `d_ff=256`, `seq_len=16`, bit-exact `int32`/`int64` NumPy -- `0` cross-CPU float drift) |
| **Anti-Relay Proof** | Post-hoc hash wrapper around identical work | **Hotkey-bound input perturbation `delta_0(hotkey)` + per-layer residual salt `salt_l(hotkey)`** (`100%` immediate relay-theft detection on a single `O(1)` spot-check) |
| **Verification Complexity** | Full re-execution (`O(L)`) | **Fiat-Shamir `O(1)` 1-layer spot-check** (`4.89x` measured speedup on 6-round TCP E2E; `5.91x` on read-only self-test) |
| **Bittensor Testnet Integration** | Offline only | Live HTTPS Substrate JSON-RPC client (`verisubnet/subtensor_rpc.py`) verified against `https://test.finney.opentensor.ai:443` (**Block `#8,737,217`**, `node-subtensor v602`, **`782` active Testnet subnets**) + `SubtensorWeightBridge` (`commit_weights`/`reveal_weights`/`set_weights`) + 1-command `scripts/deploy_testnet_subnet.sh` |
| **Economics & Anti-Collusion** | CRv3 + Fixed-Point Yuma (`kappa=0.50`) | Preserved & coupled directly to live TCP weights: **`0.000000 TAO`** cartel drain under 28% stake siege (vs `4.592 TAO` unclipped), **`0`-rao conservation drift** |

---

## 2. Repository Structure (`bittensor-subnet-template` Layout)

```text
.
|-- verisubnet/
|   |-- __init__.py          # Package metadata (v2.0.0)
|   |-- protocol.py          # VeriInferenceSynapse (bt.Synapse compatible + wire shim)
|   |-- neural_poi.py        # 6-layer quantized Transformer PoI + hotkey salts + O(1) spot-check
|   |-- crypto.py            # Ed25519 keypairs, Substrate SS58 addresses, NonceReplayGuard, safe paths
|   |-- merkle_log.py        # Domain-separated RFC-6962 SHA-256 Merkle inclusion & consistency proofs
|   |-- yuma_consensus.py    # CRv3 Commit-Reveal Weights v3 + Fixed-Point Yuma (kappa=0.50, 0-rao)
|   |-- subtensor_rpc.py     # Live Opentensor Testnet/Finney HTTPS JSON-RPC + twox128 + SCALE decoder
|   |-- explorer.py          # Strict-CSP zero-CDN interactive HTML dashboard generator
|   `-- cli.py               # Unified fail-closed CLI (--probe-testnet, --run-e2e-tcp, --verify-report)
|-- neurons/
|   |-- miner.py             # Real HTTP/1.1 TCP Axon server (/health, /VeriInferenceSynapse)
|   `-- validator.py         # Real HTTP/1.1 TCP Dendrite client + SubtensorWeightBridge + Yuma runner
|-- scripts/
|   |-- deploy_testnet_subnet.sh  # 1-command Testnet NetUID creation & neuron launch playbook
|   `-- run_local_testnet_demo.sh # 1-command local 4-process TCP E2E demo & verifier
|-- tests/
|   `-- test_verisubnet_v2.py     # 19 unit, crypto, PoI, Yuma, Merkle & live multi-process TCP tests
|-- artifacts/
|   |-- testnet_rpc_receipt.json               # Verified live Opentensor Testnet RPC snapshot
|   |-- verisubnet_v2_verification_report.json # Verified 4-process TCP E2E + Yuma + Merkle report
|   `-- verisubnet_v2_explorer.html            # Strict-CSP zero-CDN interactive HTML explorer
|-- demo/
|   |-- verisubnet_v2_demo_60s.mp4             # 60.0s 1080p30 +faststart demo video
|   |-- verisubnet_v2_demo_captions.srt        # English SRT captions
|   `-- slide_01.png .. slide_04.png           # 1920x1080 demo slides
|-- HACKQUEST_BITTENSOR_V2_SUBMISSION.md       # Track 1 & 2 submission overview & judge Q&A
|-- pyproject.toml / requirements.txt / LICENSE / SHA256SUMS.txt
```

---

## 3. Verified Live Measurements

### A. Real Multi-Process Localhost TCP E2E (`artifacts/verisubnet_v2_verification_report.json`)
Spawns **4 real OS subprocess `neurons.miner` TCP servers** (`miner-honest-0`, `miner-honest-1`, `miner-relay-thief` actively proxying TCP challenges from `miner-honest-0`, and `miner-tamper-logits`) over `6` signed Dendrite rounds (`24` TCP Synapse RPCs + `5` security probes):

| Verification Metric | Measured Result | Security / Performance Invariant |
| :--- | :---: | :--- |
| **Honest TCP PoI Queries Verified** | **12 / 12 (100.0%)** | Ed25519 auth + O(1) Fiat-Shamir layer check |
| **Live TCP Relay Theft Blocked** | **6 / 6 (100.0%)** | `HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED` |
| **Logits Tampering Blocked** | **6 / 6 (100.0%)** | `LOGITS_HEAD_MISMATCH` via H6 Merkle binding |
| **TCP / PoI / CRv3 Red-Team Probes** | **5 / 5 (100.0%)** | `HTTP 401` forged sig, `HTTP 409` replay, `HTTP 403` wrong axon, lazy layer-3 skip, CRv3 tamper |
| **Mean Full 6-Layer Miner Forward (CPU)** | **87.658 ms** | Bit-exact `int32`/`int64` NumPy Transformer |
| **Mean Validator `O(1)` Spot-Check (CPU)** | **17.933 ms** | **`4.89x` cheaper verification** (`5.91x` in self-test) |
| **40-Tempo Yuma Cartel Drain (28% Stake)** | **0.000000 TAO** | vs `4.592 TAO` unclipped; `100.0%` honest share; `0`-rao drift |
| **RFC-6962 Audit Log Root** | `b0d3b24630504f30...` | Inclusion + consistency proofs verified (`rc=2` on tamper) |
| **Automated Test Suite (`-O -B -W error`)** | **19 / 19 PASS** | Zero warnings, zero mocked TCP sockets |

### B. Live Bittensor Testnet Substrate RPC Probe (`artifacts/testnet_rpc_receipt.json`)
Directly queried against **`https://test.finney.opentensor.ai:443`** (`2026-12-25T09:27:19Z`):
- **Chain & Token**: `Bittensor` (`testTAO`, `ss58Format: 42`, `9` decimals)
- **Head Block**: **`#8,737,217`** (`0x8551c1`), `21` peers (`isSyncing: false`), `node-subtensor specVersion 602` (`transactionVersion: 3`, `30` runtime APIs)
- **Live Registered Subnets**: **`782`** verified independently by BOTH `state_getStorage(twox128("SubtensorModule") + twox128("TotalNetworks")) = 0x0e03 (782)` AND `state_call("SubnetInfoRuntimeApi_get_subnets_info", "0x")` (`53,851` SCALE bytes, compact Vec length `782`).

### Honest Deployment Disclosure
- **Live Testnet RPC connectivity and local multi-process TCP neuron execution are directly verified.**
- **`testnet_netuid_registered: false`, `live_mainnet_tao_claimed: false`**: Registering a dedicated Testnet `NetUID` requires claiming free `testTAO` via the official Bittensor Discord faucet (`#testnet-faucet`) and running `bash scripts/deploy_testnet_subnet.sh`. No fake `NetUID` or mainnet TAO emissions are claimed.

---

## 4. Quick Reproduction (Zero GPU Required)

```bash
# 1. Install minimal dependencies (numpy, cryptography)
python3 -m pip install -r requirements.txt

# 2. Run all 19 unit, crypto, PoI, Yuma & live multi-process TCP tests
python3 -O -B -W error -m unittest discover -s tests -v

# 3. Probe live Bittensor Testnet Substrate RPC directly
python3 -O -B -W error -m verisubnet.cli --probe-testnet

# 4. Run full 4-process localhost TCP E2E demo, fail-closed verifier & offline explorer
bash scripts/run_local_testnet_demo.sh /tmp/verisubnet_v2_demo

# 5. Verify the sealed report directly (exits rc=2 on any 1-bit tamper)
python3 -O -B -W error -m verisubnet.cli --verify-report artifacts/verisubnet_v2_verification_report.json
```

---

## 5. License

Released under the [MIT License](LICENSE). Built by **Nguyen Quang Huy**.
