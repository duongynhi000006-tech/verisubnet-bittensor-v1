# VeriSubnet V2.5 -- 150-Second Live Product Demo Script

**Hackathon**: HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC | Track 1 $11,000 + Track 2 $3,000)
**Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
**Live Strict-CSP Apps**: `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/` & `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif`
**Video Spec**: `1920x1080`, `30 fps`, `H.264 (yuv420p)` + `AAC 192 kbps 48 kHz stereo`, Exact Duration: `150.00s` (`2m30s`)
**Audio Track**: Offline local neural English narration (`Piper TTS en_US-ryan-medium`, MIT) over subtle continuous harmonic pad (`0` dead silence, `0` clipping)

## 16-Beat Timestamped Chapter Breakdown

### Beat 01 (`00:00.00 - 00:07.97`) -- INTRO & THESIS
- **Voiceover**: Welcome to VeriSubnet 2.5 for the HackQuest 2026 Bittensor Global Hackathon. One zero-dependency MIT stack uniting live multi-node Proof-of-Inference, 30-byte Substrate SCALE set weights, and a live Finney Yuma cartel scanner.
- **Caption**: VeriSubnet V2.5: Live Multi-Node O(1) PoI + 30-Byte SCALE set_weights + Finney #9,800,186 Yuma Audit

### Beat 02 (`00:07.97 - 00:16.90`) -- LIVE CLI: MULTI-NODE LOOPBACK E2E
- **Voiceover**: First, running our pure Python standard library protocol live in the terminal boots one validator and four HTTP loopback miners on 127.0.0.1. All nine honest queries verify while all three live Sybil relay thefts are caught and slashed.
- **Caption**: Live Terminal (0 PyPI deps): 1 Validator + 4 HTTP Miners (127.0.0.1:0) | 9/9 Honest OK | 3/3 Relay Blocked

### Beat 03 (`00:16.90 - 00:26.13`) -- ARCHITECTURE: HARDENED O(1) PoI
- **Voiceover**: Figure 1 shows how VeriSubnet stops relay parasitism and layer skipping. H zero pins each miner SS58 hotkey and challenge nonce, while full-chain Fiat-Shamir and dual preimage locks verify one spot layer at 4.89x to 9.09x O(1) speedup.
- **Caption**: Figure 1 (300 DPI): Hotkey-Bound H_0 + Full H_0..H_6 Fiat-Shamir + H_6/H_(l*-1) Preimage Locks (4.89x-9.09x)

### Beat 04 (`00:26.13 - 00:35.23`) -- LIVE CLI: 30B SCALE & 10/10 TESTS
- **Voiceover**: Next, verifying the live receipt confirms RFC-6962 append-only consistency from Epoch 1 to Epoch 3, decodes the exact 30-byte SubtensorModule set weights payload, and passes all 10 adversarial security unit tests with zero skips.
- **Caption**: Live Terminal: RFC-6962 Consistency OK | 30-Byte SCALE Decoded (netuid=1, v250) | 10/10 Unit Tests PASS

### Beat 05 (`00:35.23 - 00:47.17`) -- YUMA SLASH & 30-BYTE SCALE WIRE
- **Voiceover**: Figure 2 maps the exact consensus outcome. Honest miners converge to u16 weights 65535, 62556, and 59577 splitting one full TAO with zero rao drift, while colluder UID 3 receives zero rao and exact byte-offset 0x0000 in the 30-byte SCALE call.
- **Caption**: Figure 2 (300 DPI): u16=[65535, 62556, 59577, 0] | Colluder = 0.000000 TAO (0-Rao Drift) | 30 B SCALE Layout

### Beat 06 (`00:47.17 - 00:56.23`) -- LIVE APP 1: STRICT-CSP V2.5 PORTAL
- **Voiceover**: Now inside headless Chromium running our live Strict-CSP GitHub Pages portal with zero inline scripts and zero external CDNs. Judges access the 10-slide V2.5 deck, live multi-node protocol, Finney census, and interactive cryptography in one view.
- **Caption**: Live App #1 (docs/index.html): Strict default-src 'self' CSP (0 Inline, 0 CDN) | V2.5 Judge Quickstart

### Beat 07 (`00:56.23 - 01:05.07`) -- LIVE APP 1: PURE-JS RFC-6962 & TAMPER
- **Voiceover**: In Tab 2, clicking Verify Inclusion executes pure-JavaScript FIPS SHA-256 directly in the browser, proving Leaf zero and append-only consistency. Clicking 1-Bit Leaf Tamper flips a single bit and triggers an immediate fail-closed Merkle rejection.
- **Caption**: Live Browser Pure-JS SHA-256: RFC-6962 Inclusion & Consistency PASS -> 1-Bit Leaf Tamper REJECTED

### Beat 08 (`01:05.07 - 01:13.33`) -- LIVE APP 1: 6/6 ANTI-RELAY LAB
- **Voiceover**: In Tab 3, running all six adversarial red-team vectors blocks cross-miner relay theft, logit tampering, forged validator signatures, stale nonce replay, and lazy layer skips, ensuring zero TAO is ever awarded to dishonest miners.
- **Caption**: Live Tab 3 Red-Team Lab: 6 / 6 Adversarial Vectors Blocked (100% Defense, 0.000000 TAO to Attackers)

### Beat 09 (`01:13.33 - 01:22.97`) -- LIVE APP 1: V2.5 E2E & TESTNET V2.4
- **Voiceover**: Tab 6 unifies our V2.5 loopback E2E commands, hardened loopback-only Subtensor localnet compose file, and V2.4 zero-dependency Testnet SCALE verifier cross-checked live read-only at Opentensor Testnet Block 8,740,118.
- **Caption**: Live Tab 6: V2.5 Localnet Compose + 30B SCALE + V2.4 Testnet Block #8,740,118 (specVersion=602, 56B Account)

### Beat 10 (`01:22.97 - 01:34.17`) -- LIVE APP 2: FINNEY 128-SUBNET CENSUS
- **Voiceover**: Switching to our second Strict-CSP web app, the live Finney Yuma Scanner. Auditing all 128 active Bittensor subnets at Block 9,800,186 proves 83 of 128 subnets, or 64.8 percent, have a Nakamoto-50 score of 1, while only SN61 RedTeam reaches 3.
- **Caption**: Live App #2 (yuma-scanner.html): Finney #9,800,186 Census | 83/128 (64.8%) Nakamoto-50 = 1 | 963,039.5 TAO

### Beat 11 (`01:34.17 - 01:43.30`) -- LIVE APP 2: 41-FINDING SARIF EXPLORER
- **Voiceover**: In Tab 2, our interactive OASIS SARIF 2.1.0 explorer mirrors our zero-dependency verisubnet-audit 2.3 CLI across all 41 deterministic findings: 15 errors and 26 warnings spanning four CI policy rules ready for GitHub Code Scanning.
- **Caption**: Live SARIF Explorer (#sarif): 41 Deterministic Findings (15 Error / 26 Warning) | verisubnet-audit v2.3.0 CLI

### Beat 12 (`01:43.30 - 01:54.40`) -- PROTOCOL FINDING: KAPPA 32767 VS 32768
- **Voiceover**: In Tab 3's zero-drift BigInt Cartel Lab, we demonstrate a concrete consensus boundary finding. At an exact 50 percent stake split, Finney's Kappa 32767 leaves cartel trust at 100 percent, whereas VeriSubnet strict Kappa 32768 clips 8 cells and drops cartel trust to zero.
- **Caption**: 50.00% Stake Split Proof: Finney Kappa=32767 (100% Trust, 0 Clipped) -> Strict Kappa=32768 (0.0% Trust, 8 Clipped)

### Beat 13 (`01:54.40 - 02:03.40`) -- LIVE APP 2: 13/13 SSRF SHIELD
- **Voiceover**: In Tab 4, clicking Run SSRF Check verifies our strict Opentensor RPC allowlist shield, rejecting all 13 bypass vectors including plaintext HTTP downgrades, loopback targets, cloud metadata endpoints, userinfo spoofs, and path traversal.
- **Caption**: Live Tab 4 Security Shield: 13 / 13 SSRF Bypass Vectors Blocked (Strict Opentensor HTTPS:443 Allowlist)

### Beat 14 (`02:03.40 - 02:12.83`) -- DIFFERENTIATION & 2027 ROADMAP
- **Voiceover**: Unlike full ZKML provers that add orders-of-magnitude proving latency, VeriSubnet delivers practical O(1) cryptographic verification today. Our 2027 roadmap advances from Testnet NetUID registration to GPU Triton CUDA PoI kernels and Finney mainnet monitoring.
- **Caption**: Q1-Q4 2027 Roadmap: Testnet NetUID -> GPU INT8/FP8 CUDA PoI -> Finney Mainnet -> Ecosystem SARIF CI

### Beat 15 (`02:12.83 - 02:21.83`) -- EXPLICIT HONEST SCOPE DISCLOSURE
- **Voiceover**: We maintain complete engineering transparency. Local loopback HTTP multi-node protocols and read-only Finney and Testnet RPC audits are directly verified. Live Testnet NetUID registration is false pending free faucet testTAO, with zero extrinsics broadcast.
- **Caption**: Honest Scope: local_loopback_http_e2e_verified=TRUE | live_testnet_netuid_registered=FALSE | 0 Fabricated TX

### Beat 16 (`02:21.83 - 02:30.00`) -- CLOSING & JUDGE VERIFICATION KIT
- **Voiceover**: VeriSubnet 2.5 is MIT open source with zero third-party Python dependencies and full offline reproducibility. Explore both Strict-CSP apps, the 10-slide V2.5 deck, and our live GitHub repository today. Thank you.
- **Caption**: VeriSubnet V2.5 (MIT, 0 Deps) | github.com/duongynhi000006-tech/verisubnet-bittensor-v1 | Ready for Judges

## Explicit Honest Deployment, Localnet & Testnet Scope Disclosure
- `local_loopback_http_e2e_verified = true` (1 Validator + 4 HTTP/1.1 loopback miners on `127.0.0.1:0`, `9/9` honest OK, `3/3` relay blocked, `[65535, 62556, 59577, 0]`, `30`-byte SCALE `set_weights`).
- `read_only_rpc_audit = true` (Finney Block `#9,800,186` `128` subnets, `41` OASIS SARIF v2.1.0 findings; Testnet Block `#8,740,118` `specVersion=602`, `56B u64` Account).
- `live_testnet_netuid_registered = false` (awaits free `#testnet-faucet` `testTAO` via `tools/verisubnet_testnet_onchain.py --execute-btcli`).
- `live_mainnet_tao_claimed = false` | `onchain_extrinsics_broadcast = false` | `fabricated_tx_hashes = 0`.
