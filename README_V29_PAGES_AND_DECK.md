# VeriSubnet V2.9.0 -- Strict-CSP GitHub Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures

**Competition:** HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC`, Track 1 `$11,000 USDC`)  
**Author:** Nguyen Quang Huy | **License:** MIT (`4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`)  
**Overlay Guarantee:** Zero collisions with VeriSubnet V2.9.0 core files (`README.md`, `README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md`, `action.yml`, `.github/`, `tools/`, `benchmarks/`, `fixtures/`).

---

## Explicit Honest Deployment & Telemetry Scope

> **`LOCAL_SIMULATION_BENCHMARK`**: Read-only Finney Mainnet Block `#9,803,883` RPC reserves (`ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`) are audited locally in exact integer rao. All dTAO AMM manipulation, Commit-Reveal v2 (`CRv2`), Subtensor extrinsic replay, and static subnet autofix benchmarks run offline with:
> - `live_mainnet_tao_claimed = false`
> - `live_testnet_netuid_registered = false`
> - `onchain_extrinsics_broadcast = false`
> - `fabricated_tx_hashes = 0`
> - `paid_gpu_usd = $0.0`

---

## Synchronized VeriSubnet V2.9.0 Headline Metrics

| Verification Module | Measured Result (Bit-Exact Upstream V2.9.0) | Pinned Upstream SHA-256 |
|---|---|---|
| **dTAO AMM Manipulation & TWAP Replay** | `49,171.474464 TAO` (`49,171,474,464,468 rao`) -> `0 rao` (`100.00%` blocked), `256/256` adversarial blocked, `256/256` honest liveness, `1,808/1,808` `k_after >= k_before` swaps, `9/16` TWAP-exposed (`SN1, 5, 13, 18, 19, 21, 34, 56, 61`) | `f35b91ab0ab8db33e580b69d443f30c13453319868cf2fcdf9d7ec7d0d476e25` (core `916b6c7485cd866d7f4fdd38ca642468d7070b2b7d6f96156e737990d9dae23c`) |
| **Commit-Reveal v2 (`CRv2`) Audit** | `64` miners x `24` tempos: `24/24` weak 4B salt, `24/24` early reveal, `24/24` cross-subnet `blake2b-256` replay blocked; `2/2` copycats caught (`[10000, 10000]` bps), `0/6` honest FP | `f35b91ab0ab8db33e580b69d443f30c13453319868cf2fcdf9d7ec7d0d476e25` |
| **Subtensor Signed Extrinsic Replay** | `64` envelopes: `48/48` replays blocked (`16` immortal, `16` cross-network `genesis_hash`, `16` nonce/spec/expired), `16/16` valid accepted (`0` false rejects) | `f35b91ab0ab8db33e580b69d443f30c13453319868cf2fcdf9d7ec7d0d476e25` |
| **18-Rule Finney OASIS SARIF v2.1.0** | `65` Finney Block `#9,803,883` findings (`56` V2.8 + `9` `VS-DTAO-004`; `25` CRIT / `24` HIGH / `16` MOD) across `18` rules (`+4` V2.9 rules: `VS-DTAO-004`, `VS-CRV2-001`, `VS-CRV2-002`, `VS-EXT-001`) | `a1b21772fc71a88519a7b8ee0aa24407dcb5b48e6f36a033f3668890c4983409` |
| **Static Subnet Autofix (`--emit-patch`)** | `4 -> 0` findings via real GNU `patch -p1` (`4/4` SARIF `results[].fixes[]`, `3`-file `3`-hunk unified diff, `py_compile` PASS, hardened fixture `0` FP) | Patch `6d2f40466f20c508d2541f8d99de58fd1f0c114efc8d9368cc11b53489778ec2` / SARIF `c619b1f0df964ff977ca3ad2346bf1974c2133a5a88331a3e3f65ec63436b4b7` |
| **Zero-Injection Composite `action.yml`** | `100%` `env:`-only binding (`0` shell interpolation in `run:`), `14` backward-compatible modes (`full-v29`, `v29`, `crv2`, `patch`, ...) | `d6236eaac72f70de0c9d5b5f3fd0085ebf7168114f159b43484779a4ecacf545` |

---

## Shipped Visual & Interactive Deliverables

| Artifact Path | Specification | SHA-256 Digest |
|---|---|---|
| `media/fig1_verisubnet_v29_dtao_amm_and_twap_replay_300dpi.png` (mirrored in `docs/media/`) | `3600x2100` px, `300 DPI` (`pHYs [11811, 11811, 1]`), 100% data-driven pure-vector SVG render | `8adbea9aac7f383e32c8c0d84c14c6334a0483a502dbdf742526de397036078b` |
| `media/fig2_verisubnet_v29_crv2_extrinsic_and_18rule_patch_300dpi.png` (mirrored in `docs/media/`) | `3600x2100` px, `300 DPI` (`pHYs [11811, 11811, 1]`), 100% data-driven pure-vector SVG render | `d33c63f81ceb523358dbd30d5f974eb93dc5e1d10c1d5dc36a622caa74d4d029` |
| `deck/verisubnet_v29_bittensor_hackathon_deck.pdf` | `10` slides, `1440x810pt` (`20in x 11.25in`), `0` embedded rasters, clickable live `/URI`s | `e0df6b69e6d34c5025b408e85db5e697988f69fcfe89dde53d1965f0245f5e3c` |
| `docs/index.html` + `docs/app.js` + `docs/data/v29_portal_data.json` | Strict-CSP (`default-src 'self'`, `0` CDN, `0` inline JS/CSS, `0` `innerHTML`), 6 interactive tabs | Verified in `SHA256SUMS.txt` |

---

## Live Judge URLs

- **Interactive Strict-CSP Workbench:** https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/
- **150s HackQuest Demo Video:** https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4
- **GitHub Repository:** https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1
- **Live VeriSubnet V2.9.0 Core Commit:** https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/commit/3072fc33bed30d74b31fd4b5f51ad219c9d992ed
- **V2.9 Technical Docs:** https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md
- **V2.9 10-Slide Vector Deck PDF:** https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v29_bittensor_hackathon_deck.pdf

---

## Clean-Room Offline Verification Commands

```bash
# 1. Verify overlay cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Verify V2.9 portal data, 0-core-collision boundary, 300-DPI PNGs, Strict-CSP HTML/JS & 0-raster PDF
python3 -O -B -W error scripts/verify_v29_pages_and_deck.py

# 3. Run V2.9 pages/deck unit tests + canary mutation + adversarial CLI firewall tests
python3 -O -B -W error -m unittest discover -s tests -p "test_v29_*.py" -v

# 4. Run airgapped Strict-CSP Playwright E2E across all 6 interactive tabs
python3 -O -B -W error scripts/playwright_e2e_v29_pages.py
```
