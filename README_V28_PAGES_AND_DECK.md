# VeriSubnet V2.8.0 -- Strict-CSP Pages Portal, 300-DPI Figures & 10-Slide Pure-Vector Deck

This package synchronizes the flagship `duongynhi000006-tech/verisubnet-bittensor-v1` documentation, Strict-CSP interactive web workbench (`docs/`), `2x` `3600x2100` `300-DPI` publication figures (`media/` & `docs/media/`), and `10`-slide `1440 x 810 pt` pure-vector executive pitch deck PDF (`deck/verisubnet_v28_bittensor_hackathon_deck.pdf`, `0` embedded raster images) directly from the cryptographically pinned VeriSubnet V2.8.0 Finney Delta, dTAO MEV Replay, and 14-Rule SARIF 2.1.0 benchmark artifacts.

## Included Deliverables

- `deck/verisubnet_v28_bittensor_hackathon_deck.pdf`: 10-slide `1440 x 810 pt` pure-vector PDF (`0` embedded rasters, clickable `/URI` links to HackQuest 150s Demo Video, GitHub Repo, and Live Strict-CSP Portal).
- `media/fig1_verisubnet_v28_finney_delta_and_alerts_300dpi.png` (+ `docs/media/` mirror): `3600x2100` `300-DPI` (`pHYs [11811, 11811, 1]`) multi-block Finney `#9,800,186 -> #9,803,883` delta & 3-alert dashboard.
- `media/fig2_verisubnet_v28_mev_replay_and_14rule_sarif_300dpi.png` (+ `docs/media/` mirror): `3600x2100` `300-DPI` (`pHYs [11811, 11811, 1]`) 16-subnet block-level dTAO MEV-sandwich replay (`P0..P3`) & 14-rule / 56-finding SARIF 2.1.0 distribution.
- `docs/index.html`, `docs/app.js`, `docs/data/v28_portal_data.json`: Zero-CDN Strict-CSP (`default-src 'self'`) 6-tab interactive workbench with zero inline scripts, zero `innerHTML`, zero raw backticks, and live pure-JS RFC-6962 & BigInt Yuma verification.
- `scripts/build_v28_pages_data.py`, `scripts/generate_v28_deck_and_figures.py`, `scripts/playwright_e2e_v28_pages.py`, `scripts/verify_v28_pages_and_deck.py`, `tests/test_v28_pages_and_deck.py`.

## Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/verify_v28_pages_and_deck.py
python3 -O -B -W error scripts/playwright_e2e_v28_pages.py --docs-dir docs
python3 -O -B -W error -m unittest discover -s tests -p "test_v28_*.py" -v
```
