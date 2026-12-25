# VeriSubnet V2.6 -- Flagship Strict-CSP Pages, 10-Slide Pitch Deck PDF & 300-DPI Figures Sync

- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` | Track 1 `$11,000` + Track 2 `$3,000`)
- **Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
- **Live Strict-CSP Portal**: `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`
- **License**: [MIT](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. Deliverables & Verification Pins

| Deliverable | Path | Specification / Verification Pin |
| :--- | :--- | :--- |
| **Strict-CSP V2.6 Portal** | [`docs/index.html`](docs/index.html), [`docs/app.js`](docs/app.js), [`docs/styles.css`](docs/styles.css) | `default-src 'self'`, `0` CDN, `0` inline scripts/styles, `0` `innerHTML`, `5` interactive tabs |
| **Pinned V2.6 Telemetry Bundle** | [`docs/data/v26_stress_and_sarif_data.json`](docs/data/v26_stress_and_sarif_data.json) | Compiled from V2.6 stress (`c8cd70d9...`), SARIF (`b7161680...`), `action.yml` (`a91f93d0...`) & V2.5 (`408b3220...` / `98847617...`); bundle SHA-256 `77ccc7f5...` |
| **10-Slide Pure-Vector Deck PDF** | [`deck/verisubnet_v26_hackquest_pitch_deck.pdf`](deck/verisubnet_v26_hackquest_pitch_deck.pdf) | `10` slides, `1440x810pt` (`20in x 11.25in`), pure-vector SVG crest + clickable `/URI`s (`2,592,995 B`, `f6253595...`) |
| **300-DPI Figure 1 (Stress & O(1))** | [`media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png`](media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png) | `3600x2100`, `pHYs 11811x11811` (300 DPI), mirrored in `docs/media/` (`8f83a3fc...`) |
| **300-DPI Figure 2 (SARIF & CI)** | [`media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png`](media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png) | `3600x2100`, `pHYs 11811x11811` (300 DPI), mirrored in `docs/media/` (`cb359b22...`) |
| **Preserved Core Assets** | `docs/styles.css` (`06dc3095...`), `docs/lib/verisubnet-crypto.js` (`65c3a6b5...`), `docs/favicon.svg`, `docs/_headers`, `docs/.nojekyll`, `docs/media/fig_yuma_finney_128subnet_census_300dpi.png` (`b1e7c4a5...`) | Preserved bit-exact for zero regressions with `docs/yuma-scanner.html` |

---

## 2. Explicit Honest Deployment Scope Disclosure

- `local_deterministic_64miner_100tempo_stress_verified = true` (`6,400` weight events, `fcd8049c4d535e5f...`, `0`-rao drift)
- `local_loopback_http_e2e_verified = true` (V2.5 `1` Validator + `4` live HTTP miners)
- `read_only_rpc_audit = true` (Finney Block `#9,800,186` & Testnet Blocks `#8,737,217 / #8,738,541 / #8,740,118`, `specVersion=602`)
- **`live_testnet_netuid_registered = false`**
- **`live_mainnet_tao_claimed = false`**
- **`onchain_extrinsics_broadcast = false`**
- **`fabricated_tx_hashes = 0`**
- `paid_gpu_usd = $0.00`

---

## 3. Clean-Room Verification

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/verify_v26_flagship_sync.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v26_flagship_deck_and_pages_sync.py" -v
```
