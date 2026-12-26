# VeriSubnet V2.6 -- 150-Second Live Product Demo Video (HackQuest 2026 Bittensor Global Hackathon)

- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` | Track 1: Build a Subnet `$11,000` + Track 2: Developer Tools & Infrastructure `$3,000`)
- **Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
- **Live Strict-CSP Portal**: `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`
- **V2.6 10-Slide Pitch Deck PDF**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v26_hackquest_pitch_deck.pdf`
- **License**: [MIT](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. Master 150s Product Demo Deliverable & Technical Specifications

| Artifact | Path | Specification / Verification Pin |
| :--- | :--- | :--- |
| **Master 150s Demo Video** | [`media/bittensor_verisubnet_v26_live_demo_150s.mp4`](media/bittensor_verisubnet_v26_live_demo_150s.mp4) | `1920x1080`, `30 fps`, `H.264 (yuv420p)` + `AAC 192 kbps 48 kHz stereo`, `+faststart`, `150.00s`, `8,522,930 B` (`8.13 MiB <= 15 MiB`), SHA-256 `0d171d50...` |
| **16-Beat Visual QA Contact Sheet** | [`media/contact_sheet_v26_demo_16beats_1920x1080.png`](media/contact_sheet_v26_demo_16beats_1920x1080.png) | `1920x1080` `4x4` grid sampled directly from final encoded MP4, SHA-256 `c9748d19...` |
| **Synchronized SubRip Captions** | [`demo_captions_v26_150s.srt`](demo_captions_v26_150s.srt) | `16` monotonic cues (`00:00 -> 02:30`) matched 1:1 with offline neural English narration |
| **Timestamped 150s Script** | [`DEMO_SCRIPT_V26_150S.md`](DEMO_SCRIPT_V26_150S.md) | Complete 16-beat voiceover script, timestamps, and verification pins |
| **6 Full-Res Keyframes (`1920x1080`)** | `media/keyframe_v26_01..06_*.png` | Extracted directly from final MP4 (Cover, Live 6,400-Event Stress CLI, PoI Scaling & Merkle, BigInt Kappa Lab, 41-Finding SARIF Explorer, Honest Scope & Closing) |

![VeriSubnet V2.6 150s Live Product Demo 16-Beat Contact Sheet](media/contact_sheet_v26_demo_16beats_1920x1080.png)

---

## 2. Verified V2.6 Shipped Evidence Featured Live

1. **Live Offline Stress Verification (`verisubnet_v26_adversarial_stress_bench.py --verify-report`)**: `64` miners x `100` tempos = **`6,400` deterministic weight events** (`fcd8049c4d535e5f...`), defeating all 5 simultaneous Byzantine attacks (`28%` cartel `3,600` clips -> **`0.000000 TAO`** drain / `11.480000 TAO` saved; `600/600` Sybil blocked; `100/100` CRv3 rejected; `100/100` weight-copy blocked; `50%` boundary `kappa=32767` `20.501242 TAO` vs `32768+PoI` `0.000000 TAO`; `100.000000 TAO` with **`0`-rao drift**; `100/100` `272`-byte SCALE roundtrips; `100`-leaf RFC-6962 root `e52b9a09...`).
2. **Exact `O(1)` vs `O(L)` Quantized Transformer PoI Scaling (`L = 6, 12, 24`)**: Constant `5,568` verifier MACs (`1` layer, `7` SHA-256 ops) vs `32,768 / 65,408 / 130,688` miner MACs (`6x / 12x / 24x` exact work; observational VPS `time.process_time()` median speedup **`5.194x -> 10.424x -> 19.399x`**).
3. **Live Strict-CSP Portal & Finney Block `#9,800,186` OASIS SARIF 2.1.0 (`41` Findings) + Zero-Injection `action.yml`**: Interactive browser walkthrough of all 4 live tabs (`default-src 'self'`, `0` CDN), pure-JS SHA-256 RFC-6962 inclusion/consistency/1-bit tamper rejection, BigInt `Kappa=32767 vs 32768` lab, filterable `41`-finding SARIF explorer (`9` CRIT / `16` HIGH / `16` MOD across `16` Finney subnets, `b7161680...`), and live `--validate-sarif` + `env:`-only `action.yml` (`a91f93d0...`).

---

## 3. Explicit Honest Deployment & Verification Scope Disclosure

- `local_deterministic_64miner_100tempo_stress_verified = true`
- `local_loopback_http_e2e_verified = true`
- `read_only_rpc_audit = true` (Opentensor Finney Block `#9,800,186` & Testnet Blocks `#8,737,217 / #8,738,541 / #8,740,118`, `specVersion=602`)
- **`live_testnet_netuid_registered = false`**
- **`live_mainnet_tao_claimed = false`**
- **`onchain_extrinsics_broadcast = false`**
- **`fabricated_tx_hashes = 0`**
- `paid_gpu_usd = $0.00`

---

## 4. Clean-Room Verification

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/verify_v26_demo_video.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v26_demo_video.py" -v
```
