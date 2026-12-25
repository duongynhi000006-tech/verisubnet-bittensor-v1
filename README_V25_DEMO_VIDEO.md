# VeriSubnet V2.5 -- 150-Second Live Product Demo Video Pack

- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` | Track 1: Build a Subnet `$11,000` & Track 2: Developer Tools & Infrastructure `$3,000`)
- **Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
- **Live Strict-CSP Apps**:
  - Unified PoI & V2.5 Portal: `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`
  - Finney Yuma Scanner & 41-Finding SARIF UI: `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif`
- **License**: [MIT](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. Master Deliverable & Technical Specifications

| Artifact | Path | Specification / Verification Pin |
| :--- | :--- | :--- |
| **Master 150s Product Demo Video** | [`media/bittensor_verisubnet_v25_live_e2e_demo_150s.mp4`](media/bittensor_verisubnet_v25_live_e2e_demo_150s.mp4) | `1920x1080`, `30 fps`, `H.264 (yuv420p)` + `AAC 192 kbps 48 kHz stereo`, `150.00s`, `9,236,891 B` (`226921bf...`) |
| **16-Beat Visual QA Contact Sheet** | [`media/contact_sheet_v25_demo_16beats_1920x1080.png`](media/contact_sheet_v25_demo_16beats_1920x1080.png) | `1920x1080` `4x4` grid sampled directly from final encoded MP4 (`196e93f5...`) |
| **Synchronized SubRip Captions** | [`demo_captions_v25_150s.srt`](demo_captions_v25_150s.srt) | `16` monotonic cues (`00:00 -> 02:30`) matched 1:1 with neural voiceover |
| **Timestamped Demo Script** | [`DEMO_SCRIPT_V25_150S.md`](DEMO_SCRIPT_V25_150S.md) | Complete 16-beat chapter script and spoken narration transcript |
| **6 Full-Res Keyframes (`1920x1080`)** | `media/keyframe_01..06_*.png` | Extracted directly from final encoded MP4 covering Intro, Live Terminal E2E, 30B SCALE, Portal, Finney Census & Honest Scope |

![VeriSubnet V2.5 150s Demo Video 16-Beat Contact Sheet](media/contact_sheet_v25_demo_16beats_1920x1080.png)

---

## 2. What the 150-Second Walkthrough Proves Live

1. **V2.5 Live Multi-Node Loopback Validator/Miner Protocol (`tools/verisubnet_v25_live_e2e_protocol.py`, `0` PyPI deps)**: Real terminal capture booting `1` `VeriSubnetValidator` + `4` live HTTP/1.1 loopback miners on `127.0.0.1:0` (`9/9` honest PoI OK at `4.89x-9.09x` O(1) speedup, `3/3` Sybil relay thefts blocked with `HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED`, HTTP `401/403/409` red-team probes blocked, `10/10` unit tests passing).
2. **Fixed-Point Yuma Colluder Slash, RFC-6962 Consistency & `30`-Byte Substrate SCALE `set_weights`**: Live receipt verification + SCALE roundtrip decode (`0x0700010010000001000200030010ffff5cf4b9e80000fa00000000000000`), proving converged `u16` weights **`[65535, 62556, 59577, 0]`**, `0.000000 TAO` colluder drain, exact `0`-rao conservation drift, and RFC-6962 Epoch 1 (`size=4`) -> Final (`size=12`) consistency.
3. **Live Headless Chromium Walkthrough of BOTH Upgraded Strict-CSP Apps (`docs/index.html` & `docs/yuma-scanner.html#sarif`)**: Pure-JS SHA-256 RFC-6962 inclusion & 1-bit tamper rejection, `6/6` Anti-Relay Attack Lab, Tab 6 V2.5 E2E + `docker-compose.localnet.yml` + V2.4 Testnet Block `#8,740,118`, live Finney `#9,800,186` 128-subnet census (`83/128 = 64.8%` `Nakamoto-50 = 1`), `41`-finding OASIS SARIF v2.1.0 explorer (`verisubnet-audit v2.3.0`), `50.00%` Kappa `32767 vs 32768` tie divergence (`100%` trust -> `0.0%` trust, `8` clipped cells), and `13/13` SSRF shield.
4. **Audio Quality Engineering**: Offline local neural English narration (`Piper TTS en_US-ryan-medium`, MIT) mixed over a subtle continuous harmonic pad (`mean_volume >= -25 dBFS`, `max_volume <= -0.1 dBFS` zero clipping, `0` dead silence segments).

---

## 3. Explicit Honest Deployment, Localnet & Testnet Scope Disclosure

- `local_loopback_http_e2e_verified = true`
- `read_only_rpc_audit = true` (Finney Block `#9,800,186` `specVersion=602`, Testnet Block `#8,740,118`)
- `live_testnet_netuid_registered = false` (awaits free `#testnet-faucet` `testTAO` via `tools/verisubnet_testnet_onchain.py --execute-btcli`)
- `live_mainnet_tao_claimed = false`
- `onchain_extrinsics_broadcast = false`
- `fabricated_tx_hashes = 0`

---

## 4. Clean-Room Verification

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/verify_v25_demo_video.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v25_demo_video.py" -v
```
