# VeriSubnet V2.7.0 -- Flagship Strict-CSP Pages, 10-Slide Pure-Vector Pitch Deck & 2x 300-DPI Figures

- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` -- Track 1 `$11k` + Track 2 `$3k`)
- **Live Strict-CSP Workbench (`0` CDN)**: [`https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`](https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/)
- **10-Slide Pure-Vector Deck PDF (`v2.7.0`)**: [`deck/verisubnet_v27_bittensor_hackathon_deck.pdf`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v27_bittensor_hackathon_deck.pdf)
- **150-Second Live Walkthrough Demo Video**: [`https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4`](https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4)
- **License**: [MIT](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. Synced V2.7.0 Visual & Portal Deliverables

| Artifact | Path | Verification Specification / SHA-256 Pin |
| :--- | :--- | :--- |
| **Strict-CSP Flagship Portal (`0` CDN)** | `docs/index.html`, `docs/app.js`, `docs/data/v27_portal_data.json` | 6 interactive tabs: dTAO AMM (`963,039.50` TAO / `16` subnets), CRv3 Collusion (`6/6` `100%` P/R), `12`-Rule / `53`-Finding SARIF, V2.6 Stress + `O(1)` PoI + Pure-JS RFC-6962, BigInt Yuma `Kappa=32767/32768`, Honest Scope (`1cf8f9db634cb30f34024c1bea51cd421feb8214229bff75269a25c630a319a5`) |
| **10-Slide Pure-Vector Pitch Deck PDF** | `deck/verisubnet_v27_bittensor_hackathon_deck.pdf` | `10` slides, `1440x810pt` (`16:9`), pure-vector SVG badge, clickable live `/URI`s, `2,401,207 B` (`b6ab851db3893e8af2574f5b411606552ec5324395585144ea6da8c23e0bac42`) |
| **300-DPI Figure 1 (dTAO AMM & Finney 16)** | `media/fig1_verisubnet_v27_dtao_amm_and_finney16_300dpi.png` (== `docs/media/...`) | `3600x2100`, `pHYs 11811x11811 u=1` (`300 DPI`), `db9743c4e5595d140cd41f88ab35ed2e3f6e556b87a360cc664dda4d73037492` |
| **300-DPI Figure 2 (CRv3 & 12-Rule SARIF)** | `media/fig2_verisubnet_v27_crv3_collusion_and_12rule_sarif_300dpi.png` (== `docs/media/...`) | `3600x2100`, `pHYs 11811x11811 u=1` (`300 DPI`), `07d96101ff665416c5cbcea76a7fa38f1ccd27849c1aa6a1d6e9b9365727eed3` |

---

## 2. Explicit Honest Deployment & Verification Scope Disclosure

- `live_testnet_netuid_registered = false` | `live_mainnet_tao_claimed = false` | `onchain_extrinsics_broadcast = false` | `fabricated_tx_hashes = 0` | `paid_gpu_usd = $0.00`.
- All `53` Finney Block `#9,800,186` SARIF findings (`41` Yuma + `12` dTAO liquidity/reserve-drain diagnostics across `963,039.500856 TAO`) are static read-only RPC risk assessments, not claimed live mainnet exploits.

---

## 3. Clean-Room Verification

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/verify_v27_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v27_pages_and_deck.py" -v
```
