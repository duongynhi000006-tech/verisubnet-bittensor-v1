# VeriSubnet V2.5 -- Zero-Dependency Multi-Node Live Validator/Miner HTTP Protocol, CRv3, PoI, RFC-6962 & SCALE `set_weights` Localnet E2E

- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` Pool | Track 1: Build a Subnet `$11,000 USDC`)
- **Public Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
- **Runtime**: 100% Python 3.10+ standard library (`0` third-party PyPI dependencies, `0` external network calls required)
- **Author**: Nguyen Quang Huy | **License**: [MIT](LICENSE)

---

## 1. Honest Deployment & Localnet Scope Disclosure

- **`local_loopback_http_e2e_verified`**: **`true`** (real multi-server HTTP/1.1 TCP loopback `127.0.0.1:0` protocol run: `1` `VeriSubnetValidator` + `4` live HTTP `VeriSubnetMiner` servers).
- **`live_testnet_netuid_registered`**: **`false`** (on-chain Bittensor Testnet NetUID creation awaits free `testTAO` from the official `#testnet-faucet` via `tools/verisubnet_testnet_onchain.py --execute-btcli`).
- **`live_mainnet_tao_claimed`**: **`false`** (`0` mainnet TAO claims).
- **`onchain_extrinsics_broadcast`**: **`false`** (SCALE `SubtensorModule.set_weights` payloads are encoded and roundtrip-verified offline/localnet-ready; `0` extrinsics broadcast during verification).
- **`fabricated_tx_hashes`**: **`0`** (zero synthetic block hashes or transaction hashes).

---

## 2. End-to-End Multi-Node Protocol Architecture (`1 Validator + 4 Live HTTP Miners`)

`tools/verisubnet_v25_live_e2e_protocol.py` boots **4 live HTTP/1.1 loopback servers** bound strictly to `127.0.0.1:0` (ephemeral OS TCP ports, cleanly torn down in `try/finally`):

| UID | Role | SS58 Prefix-42 Identity | Behavior Under Live HTTP Challenge | Converged `u16` Weight & Emission |
| ---: | :--- | :--- | :--- | :--- |
| `0` | `honest` | Deterministic SS58-42 hotkey | Executes full 6-layer quantized `int32`/`int64` MHA + SwiGLU forward bound to own SS58 + challenge nonce | Non-zero converged `u16` weight (`> 0`) |
| `1` | `honest` | Deterministic SS58-42 hotkey | Executes genuine hotkey-bound 6-layer PoI forward + valid `O(1)` layer slice | Non-zero converged `u16` weight (`> 0`) |
| `2` | `honest` | Deterministic SS58-42 hotkey | Executes genuine hotkey-bound 6-layer PoI forward + valid `O(1)` layer slice | Non-zero converged `u16` weight (`> 0`) |
| `3` | `sybil_relay_colluder` | Deterministic SS58-42 hotkey | Relays validator challenge over real loopback HTTP to honest `UID 0`, steals response, re-signs under `UID 3` (also supports `lazy_layer_skip` & `logits_tamper`) | **Slashed to `0` (`u16=0`, `0` rao / `0.000000 TAO` drain)** |

### Cryptographic & Consensus Primitives (`tools/verisubnet_v25_crypto_scale.py`)

1. **Hotkey-Bound Proof-of-Inference (PoI) & `O(1)` Fiat-Shamir Spot-Check**:
   - `H_0 = SHA256("VS25_H0|" || challenge_nonce || miner_ss58 || prompt_bytes)` binds the inference trace to the exact responding miner's SS58 hotkey and unique nonce.
   - Each quantized `int32`/`int64` Transformer layer `l = 1..6` mixes `salt_l = SHA256("VS25_SALT|" || H_{l-1} || l || miner_ss58)` and commits `H_l = SHA256("VS25_LAYER|" || l || H_{l-1} || state_l)`.
   - Validator derives `l* = 1 + (SHA256("VS25_FS|" || H_0 || H_1 || ... || H_6 || logits_sha256)[0] % 6)` over the FULL commitment chain and verifies `H_0`, `H_6 == H_LAYER(6, H_5, final_state)`, `H_{l*-1} == H_LAYER(l*-1, H_{l*-2}, spot_in)` (or `spot_in == initial_state` when `l* = 1`), `state_{l*-1} -> state_{l*}` (`O(1)` single-layer replay vs `6`-layer miner forward), `H_{l*}`, and `logits_sha256` head binding.
   - Relaying honest `UID 0`'s trace fails immediately with `HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED`; skipping layers fails with `POI_LAYER_COMMITMENT_MISMATCH`; tampering logits fails with `LOGITS_HEAD_MISMATCH`.
   - Miner HTTP endpoints enforce authenticated HMAC-SHA256 validator requests (`HTTP 401` on forged auth), target axon SS58 binding (`HTTP 403` on wrong axon), and strict nonce replay protection (`HTTP 409` on replayed nonce).
2. **RFC-6962 Merkle Transparency Log**:
   - Domain-separated SHA-256 (`0x00 || leaf`, `0x01 || left || right`) logging every epoch query receipt with verifiable inclusion proofs (honest & slashed leaves) and append-only consistency proofs across epochs.
3. **Commit-Reveal v3 (CRv3) Epoch Weights & Fixed-Point Yuma (`KAPPA_U16 = 32768`)**:
   - Validator commits `BLAKE2b-256("VS25_CRV3|" || netuid || epoch || validator_ss58 || dests_scale || weights_scale || version_key || salt32)` before reveal window `[commit_block + reveal_period, commit_block + reveal_period + max_window]`.
   - Integer fixed-point Yuma consensus (`KAPPA_U16 = 32768`, `0`-rao conservation drift) verifies that the slashed colluder receives strictly `0 rao` (`0.000000 TAO`).
4. **Substrate SCALE `SubtensorModule.set_weights` (`u16` Vector) Encoder & Roundtrip Decoder**:
   - Encodes canonical `netuid: u16_le`, `SCALE Compact(len(dests)) + dests: Vec<u16_le>`, `SCALE Compact(len(weights)) + weights: Vec<u16_le>` (Bittensor `MAX_U16 = 65535` normalized, colluder strictly `0`), and `version_key: u64_le`, outputting BOTH metadata-independent `call_args_scale_hex` and full `call_scale_hex` (`pallet_index || call_index || call_args_scale`) with verified roundtrip decoding.

---

## 3. Clean-Room Usage & Optional Localnet Setup

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run live multi-node loopback E2E (1 Validator + 4 HTTP Miners, 3 epochs = 12 live HTTP queries)
python3 -O -B -W error tools/verisubnet_v25_live_e2e_protocol.py \
  --run-local-e2e --epochs 3 --netuid 1 --version-key 250 \
  --out-json /tmp/verisubnet_v25_e2e_receipt.json

# 3. Independently verify the emitted epoch receipt (RFC-6962 proofs, CRv3, SCALE roundtrip, 0 TAO colluder drain)
python3 -O -B -W error tools/verisubnet_v25_live_e2e_protocol.py \
  --verify-receipt /tmp/verisubnet_v25_e2e_receipt.json

# 4. Decode any SubtensorModule.set_weights SCALE hex payload
python3 -O -B -W error tools/verisubnet_v25_live_e2e_protocol.py \
  --decode-set-weights <HEX_PAYLOAD>

# 5. Run full offline/loopback unit & adversarial security test suite (10 tests, 0 skips)
python3 -O -B -W error -m unittest discover -s tests -p "test_v25_*.py" -v

# 6. Optional: launch official Subtensor Localnet on loopback 127.0.0.1:9944
docker compose -f docker-compose.localnet.yml up -d subtensor-localnet
```
