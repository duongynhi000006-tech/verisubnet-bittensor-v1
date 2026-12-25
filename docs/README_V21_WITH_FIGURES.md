# VeriSubnet V2.1 -- Interactive $0 GitHub Pages Explorer & 1-Click Testnet NetUID Kit

**HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC)** | **Track 1: Build a Subnet** & **Track 2: Developer Tools & Infrastructure**
**License**: MIT (`LICENSE`) | **Author**: Nguyen Quang Huy

![VeriSubnet V2.1 -- Cryptographic Proof-of-Inference, O(1) Anti-Relay & BigInt Yuma Subnet](media/cover_verisubnet_v21_1920x1080.png)

VeriSubnet V2.1 extends the sealed multi-process **VeriSubnet V2** Bittensor subnet (`19/19` tests, `4.89x` O(1) quantized 6-layer Transformer spot-check speedup, `100%` relay-theft block, `0.000000 TAO` cartel drain, Opentensor Testnet Block `#8,737,217` / `782` subnets) with:

1. **Strict-CSP Zero-CDN Interactive GitHub Pages Explorer (`docs/index.html`, `docs/_headers`, `docs/.nojekyll`)**:
   - Deployable at **`$0` hosting cost** on GitHub Pages (`https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`).
   - **Strict CSP**: `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'none';` (`0` external scripts, `0` external CDNs, `0` runtime `fetch()` calls).
   - **5 Interactive Verification Tabs**:
     * **Tab 1 -- Overview & `O(1)` Compute Asymmetry**: Live KPI cards (`4.89x` speedup `87.66 -> 17.93 ms`, `12/12` honest TCP PoI, `6/6` relay blocked, `6/6` logits tamper blocked, `0.000000 TAO` cartel drain, Testnet Block `#8,737,217` / `782` subnets) + SVG benchmarks + Honest Deployment Disclosure.
     * **Tab 2 -- Interactive 6L Transformer PoI & Live Pure-JS SHA-256 RFC-6962 Proof Inspector**: Inspect all `24` recorded localhost TCP Axon/Dendrite traces (`6` rounds x `4` OS subprocess miners), exact `16` challenge tokens, `activation_merkle_root`, Fiat-Shamir layer `k*`, CRv3 commit/reveal hashes, and **execute real in-browser pure-JS SHA-256 RFC-6962 inclusion (`Leaf 0 -> b0d3b246...`), consistency (`Mid-6 -> Final-12`), and 1-bit tamper rejection**!
     * **Tab 3 -- Interactive `6/6` Anti-Relay & Red-Team Attack Lab**: Trigger each of the `6` live-proven attack vectors individually or in batch (`ATK-01` Live TCP Relay Theft, `ATK-02` Logits Tampering, `ATK-03` Forged Ed25519 `HTTP 401`, `ATK-04` Stale Nonce Replay `HTTP 409`, `ATK-05` Cross-Axon Misdirection `HTTP 403`, `ATK-06` Lazy Layer-3 Skip + CRv3 Early/Tampered Reveal).
     * **Tab 4 -- Interactive BigInt Fixed-Point Yuma (`kappa=0.50`) & `0`-rao Conservation Simulator**: Exact `BigInt` port of `verisubnet/yuma_consensus.py` matching sealed Python output to the single rao (`0.000000 TAO` VeriSubnet drain vs `4.592000 TAO` unclipped at `28%` stake across `40` tempos; `0` rao conservation drift across `40,000,000,000 rao`) with live sliders and an honest `51%` Byzantine boundary preset.
     * **Tab 5 -- Live Opentensor Testnet RPC Telemetry & 1-Click NetUID Checklist**: Full Substrate JSON-RPC receipt (`specVersion 602`, `21` peers, `twox128("SubtensorModule") + twox128("TotalNetworks") = 0x0e03 (782)` + `SubnetInfoRuntimeApi` `53,851` SCALE bytes) plus exact 1-command registration flow.
2. **Fail-Closed 1-Click Testnet Registration Kit (`register_testnet_netuid.sh` + `testnet_preflight_verifier.py`)**:
   - Pure-stdlib Python 3 verifier validating Opentensor HTTPS host allowlist, Substrate `twox128` storage key parity, SCALE compact `u32` decoding, Substrate SS58 prefix-`42` BLAKE2b checksums, and `testTAO` balance floor (`>= 100.0` default) before `btcli subnet create` / `btcli subnet register`.

![Figure 1: 6-Layer Transformer O(1) Proof-of-Inference, RFC-6962 Architecture & Latency](media/fig1_verisubnet_v21_poi_architecture_and_latency_300dpi.png)

![Figure 2: 6/6 Anti-Relay & Red-Team Attack Defense Matrix (17/17 Blocked)](media/fig2_verisubnet_v21_antirelay_attack_matrix_300dpi.png)

## Honest Deployment Disclosure
- `local_tcp_multiprocess_verified: true`, `live_testnet_rpc_verified: true` (`https://test.finney.opentensor.ai:443`, Block `#8,737,217`, `782` subnets).
- `testnet_netuid_registered: false`, `live_mainnet_tao_claimed: false`: Attaching a live Testnet `NetUID` requires claiming free `testTAO` via the official Bittensor Discord faucet (`#testnet-faucet`) and running `bash register_testnet_netuid.sh`.

![Figure 3: BigInt Fixed-Point Yuma (kappa=0.50), 0-rao Conservation & Honest Deployment Disclosure](media/fig3_verisubnet_v21_bigint_yuma_and_disclosure_300dpi.png)

## Offline Reproduction & Clean-Room Audit

```bash
# 1. Verify pinned V2 manifest & explorer bit-exact determinism (read-only)
python3 -O -B -W error verisubnet_v21_explorer_builder.py --verify-pinned

# 2. Run airgapped test suite (includes Node.js V8 SHA-256 RFC-6962 & BigInt Yuma parity!)
python3 -O -B -W error -m unittest discover -s tests -v

# 3. Run safe offline dry-run of the 1-click Testnet NetUID registration kit
bash register_testnet_netuid.sh --dry-run --offline

# 4. Run live read-only Opentensor Testnet RPC preflight probe (requires internet)
python3 -O -B -W error testnet_preflight_verifier.py --probe-live-testnet
```
