# VeriSubnet V2.6 -- 150-Second Live Product Demo Narration Script

**Hackathon**: HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC | Track 1 $11k + Track 2 $3k)
**Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
**Live Strict-CSP Portal**: `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`
**Video Spec**: `1920x1080`, `30 fps`, `H.264 (yuv420p)` + `AAC 192 kbps 48 kHz stereo`, `+faststart`, Exact Duration: `150.00s` (`<= 15 MiB`)
**Audio Track**: Offline local neural English narration (`Piper TTS en_US-ryan-medium`, MIT) calibrated to `-18 dBFS +/- 1 dB` over subtle harmonic pad (`0` clipping, `0` dead silence >= 2s)

## 16-Beat Timestamped Walkthrough

### Beat 01 (`00:00.00 - 00:07.83`) -- VERISUBNET V2.6 FLAGSHIP OVERVIEW
- **Voiceover**: Welcome to VeriSubnet version 2.6 for the HackQuest Bittensor Global Hackathon. We deliver a Byzantine-hardened inference subnet and zero-injection SARIF 2.1 security gate with zero PyPI dependencies.
- **Caption**: VeriSubnet V2.6 (MIT) -- 6,400 Stress Events | 19.40x O(1) PoI | 41 Finney SARIF Findings | 0 PyPI Deps

### Beat 02 (`00:07.83 - 00:15.47`) -- LIVE FINNEY #9,800,186 DUAL RISK
- **Voiceover**: Bittensor AI subnets face two coupled risks: miner relay theft at the inference layer, and extreme stake concentration where 83 of 128 Finney subnets have Nakamoto-50 equal to 1.
- **Caption**: Live Finney Block #9,800,186 Census: 83/128 (64.8%) Nakamoto-50 = 1 | 963,039.5 TAO Audited | Kappa=32767 Gap

### Beat 03 (`00:15.47 - 00:25.87`) -- SIX-STAGE CRYPTOGRAPHIC PIPELINE
- **Voiceover**: VeriSubnet V2.6 enforces six layers of defense: hotkey-bound input hashing, quantized Transformer commitments, O of 1 Fiat-Shamir spot-checks, CRv3 commit-reveal, strict Kappa clipping, and RFC-6962 logs.
- **Caption**: Six-Stage Defense: SS58-42 Nonce -> Int32 PoI -> O(1) Fiat-Shamir -> CRv3 -> Kappa=32768 & 272B SCALE -> SARIF

### Beat 04 (`00:25.87 - 00:34.93`) -- LIVE CLI: 6,400-EVENT STRESS PROOF
- **Voiceover**: Executing our offline stress benchmark verifies 64 miners across 100 tempos bit-for-bit, confirming zero cartel drain, zero rao drift across 100 TAO, and 100 272-byte SCALE roundtrips.
- **Caption**: Live CLI (--verify-report): 6,400 Events | Core fcd8049c... | 0.000000 TAO Drain | 100/100 272B SCALE | 0-Rao Drift

### Beat 05 (`00:34.93 - 00:45.20`) -- FIVE SIMULTANEOUS ATTACKS DEFEATED
- **Voiceover**: All five simultaneous adversarial vectors fail cleanly: 28 percent cartel collusion loses 3,600 clipped cells with 11.48 TAO saved, alongside 600 Sybil, 100 CRv3, and 100 front-run blocks.
- **Caption**: 5-Attack Matrix: 28% Cartel 0.00 TAO (11.48 Saved) | 600/600 Sybil | 100/100 CRv3 | 100/100 Copy | 50% Tie Mitigated

### Beat 06 (`00:45.20 - 00:54.33`) -- 300-DPI PLATE 1: STRESS & O(1) SCALING
- **Voiceover**: Publication Figure 1 pairs the 5-attack stress results with exact O of 1 versus O of L scaling. Verifier compute stays flat at 5,568 MACs while miner depth grows from 6 to 24 layers.
- **Caption**: 300-DPI Plate 1: 5,568 Flat Verifier MACs vs 32,768 / 65,408 / 130,688 Miner MACs (5.194x -> 10.424x -> 19.399x CPU)

### Beat 07 (`00:54.33 - 01:03.13`) -- LIVE PORTAL TAB 1: STRESS LAB
- **Voiceover**: Our Strict-CSP GitHub Pages portal loads with zero external CDNs and zero inline scripts, letting judges filter all five defeated attacks and inspect the 100-leaf RFC-6962 Merkle root.
- **Caption**: Live Strict-CSP Portal Tab 1 (0 CDN): Filterable 64-Miner x 100-Tempo Stress Matrix & 100-Leaf RFC-6962 Root

### Beat 08 (`01:03.13 - 01:14.73`) -- LIVE PORTAL TAB 2: O(1) PoI & MERKLE
- **Voiceover**: In Tab 2, selecting 24 layers reveals 19.40x CPU-median speedup at 130,688 miner MACs, while our pure JavaScript SHA-256 verifier proves inclusion, consistency, and instant 1-bit tamper rejection.
- **Caption**: Live Portal Tab 2: L=24 (19.399x) + Pure-JS SHA-256 RFC-6962 Inclusion PASS -> Consistency PASS -> 1-Bit Tamper REJECTED

### Beat 09 (`01:14.73 - 01:26.07`) -- KAPPA=32767 VS 32768 TIE BOUNDARY
- **Voiceover**: Attack 5 exposes a critical consensus bug: at an exact 50 percent stake split, default Kappa 32767 leaks 20.50 TAO, whereas strict Kappa 32768 with PoI catches all 100 ties with zero drain.
- **Caption**: Attack 5 Proof (50/50 Split): On-Chain 32767 Leaks 20.501242 TAO vs Strict 32768+PoI: 31,200 Clips, 0.000000 TAO Drain

### Beat 10 (`01:26.07 - 01:36.03`) -- LIVE PORTAL TAB 4: BIGINT YUMA LAB
- **Voiceover**: Tab 4 runs a 1-to-1 BigInt Yuma simulator right in the browser. Switching from 32767 to 32768 at 50 percent stake immediately drops cartel validator trust from 100 percent down to zero.
- **Caption**: Live Portal Tab 4 (BigInt Yuma): 50% Tie Kappa=32767 (100% Trust, 0 Clips) -> Kappa=32768 (0.0% Trust, 0-Rao Drift)

### Beat 11 (`01:36.03 - 01:44.67`) -- 300-DPI PLATE 2: FINNEY SARIF & CI
- **Voiceover**: Figure 2 ranks all 16 audited Finney subnets against the 50 percent threshold, mapping 41 real OASIS SARIF 2.1 findings alongside our zero-injection GitHub Action and 8-rule security catalog.
- **Caption**: 300-DPI Plate 2: 16 Finney Subnets -> 41 OASIS SARIF 2.1.0 Hits (9 CRIT / 16 HIGH / 16 MOD) + 8-Rule CI Gate

### Beat 12 (`01:44.67 - 01:53.87`) -- LIVE PORTAL TAB 3: 41 SARIF EXPLORER
- **Voiceover**: In Tab 3, teams filter all 41 real Finney findings by severity, rule, or subnet, inspecting exact CWE tags, HHI concentration, 64-hex fingerprints, and copyable zero-injection workflow YAML.
- **Caption**: Live Portal Tab 3: Interactive 41-Finding Finney SARIF 2.1.0 Browser (All 41 -> 9 CRITICAL) + Copyable action.yml

### Beat 13 (`01:53.87 - 02:02.07`) -- LIVE CLI: SARIF VALIDATOR & ACTION.YML
- **Voiceover**: Running our SARIF validator offline verifies all 41 Finney findings and 8 security rules, while our env-only composite action blocks all 11 adversarial shell injection and path traversal tests.
- **Caption**: Live CLI (--validate-sarif & action.yml): 41 Findings (b7161680...) | 11/11 Bash Injection Negatives Blocked rc=2

### Beat 14 (`02:02.07 - 02:12.83`) -- TRACK 2 DEVELOPER TOOLS STACK
- **Voiceover**: For Track 2, VeriSubnet unifies four zero-dependency developer tools: the reusable GitHub Action, Strict-CSP portal, installable verisubnet-audit CLI, and Testnet SCALE RPC verifier checked at Block 8,740,118.
- **Caption**: Track 2 Tools: Zero-Injection action.yml | Strict-CSP Portal | verisubnet-audit CLI | Testnet Block #8,740,118 Verifier

### Beat 15 (`02:12.83 - 02:21.70`) -- COMPETITIVE EDGE & 2027 ROADMAP
- **Voiceover**: Unlike heavy ZK-ML provers or manual audits, VeriSubnet delivers up to 19.4x O of 1 speedup at zero GPU cost, scaling cleanly from Testnet NetUID launch to GitHub Marketplace and mainnet AI.
- **Caption**: Competitive Edge: 19.40x O(1) Speedup | 0.00 TAO Tie Defense | 0 PyPI & $0.00 GPU | 3-Phase Production Roadmap

### Beat 16 (`02:21.70 - 02:30.00`) -- HONEST SCOPE & JUDGE LINKS
- **Voiceover**: All benchmarks and loopback protocols run offline; Testnet NetUID registration and mainnet claims remain explicitly false with zero fabricated transaction hashes. Explore VeriSubnet V2.6 today.
- **Caption**: VeriSubnet V2.6 (MIT) | live_testnet_netuid_registered=FALSE | duongynhi000006-tech.github.io/verisubnet-bittensor-v1/

## Explicit Honest Deployment & Verification Scope Disclosure
- `local_deterministic_64miner_100tempo_stress_verified = true` (`6,400` weight events, `fcd8049c4d535e5f...`, `0`-rao drift).
- `local_loopback_http_e2e_verified = true` & `read_only_rpc_audit = true` (Finney Block `#9,800,186` & Testnet Block `#8,740,118`, `specVersion=602`).
- `live_testnet_netuid_registered = false` | `live_mainnet_tao_claimed = false` | `onchain_extrinsics_broadcast = false` | `fabricated_tx_hashes = 0` | `paid_gpu_usd = $0.00`.
