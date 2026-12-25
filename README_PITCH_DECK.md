# VeriSubnet V2.2 -- HackQuest 2026 Bittensor Technical Judge Pitch Deck & 300-DPI Finney Census Pack

- **Project**: VeriSubnet V2.2 -- Verifiable Quantized Neural Inference Subnet (`O(1)` Fiat-Shamir PoI + `CRv3` + `RFC-6962`), Strict-CSP Explorer & Live Opentensor Finney Yuma Cartel-Risk Scanner
- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` -- Track 1: Build a Subnet `$11,000` & Track 2: Developer Tools & Infrastructure `$3,000`)
- **Live Public GitHub Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1` (Pinned Commit `b69a7d50`, `42/42` SHA-256 verified)
- **Live Strict-CSP GitHub Pages App #1 (V2.1 Subnet Explorer)**: `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/` (`docs/index.html`)
- **Live Strict-CSP GitHub Pages App #2 (V2.2 Live Finney Yuma Scanner)**: `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html` (`docs/yuma-scanner.html`)
- **Live 150s Product Demo Video**: `UNNbrVRaxb_lTiMeST9JX.mp4` (`150.000s`, `1920x1080`, `30 fps`)
- **Author**: Nguyen Quang Huy | **License**: MIT (`LICENSE`, SHA-256 `4955bfca...`)

---

## 1. Deliverable Inventory (`15` Files = `14` Hashed Artifacts + `SHA256SUMS.txt`)

1. `docs/media/fig_yuma_finney_128subnet_census_300dpi.png` -- `3600x2100` (`12x7 in` @ `300 DPI`) publication figure directly parsed from the pinned live Finney Block `#9,800,186` JSON snapshot (`0bfb52dd...`):
   - **Panel A**: Ecosystem-wide `SN1..SN128` active `StakeWeight` census (`83/128 = 64.8%` `Nakamoto-50 = 1`, `44/128 = 34.4%` `Nakamoto-50 = 2`, `1/128 = 0.8%` `Nakamoto-50 = 3` [`SN61 RedTeam`]).
   - **Panel B**: Top-1 validator share and liquidity pool breakdown across `16` audited flagship live subnets (`963,039.5 TAO` pooled; `9 CRITICAL / 6 HIGH / 1 MODERATE / 0 LOW`) against the `50%` majority breach boundary.
   - **Panel C**: Exact `40`-tempo BigInt Yuma boundary table comparing on-chain Finney `Kappa = 32767` (`49.9992%`) vs VeriSubnet strict `KAPPA_U16 = 32768` (`50.0008%`) at `28%`, `49%`, `50%`, and `51%` cartel stake shares (`0`-rao conservation drift).
2. `deck/verisubnet_v22_bittensor_judge_deck.pdf` -- `10`-page widescreen `16:9` vector PDF (`1440 x 810 pts`, `Title: VeriSubnet V2.2 -- HackQuest Bittensor Technical Judge Pitch Deck`, real selectable vector text on all `10/10` pages, embedded `300-DPI` census figure, zero external CDN/network assets).
3. `deck/slide_01.png` .. `deck/slide_10.png` -- Exact `1920x1080` RGB PNG renders of all `10` deck slides, each visually inspected at high resolution (`0` clipping, `0` overlap, `0` OPSEC leaks):
   - **Slide 01**: Title, Live Repo (`b69a7d50`), Dual Live Pages Apps, `150s` Demo Video & Headline KPIs.
   - **Slide 02**: The Dual Attack Surface (Subnet Compute/Relay Fraud + Consensus Validator Centralization).
   - **Slide 03**: Live Empirical Discovery on Finney Block `#9,800,186` (`fig_yuma_finney_128subnet_census_300dpi.png` embedded).
   - **Slide 04**: Protocol Boundary Deep Dive (`Kappa = 32767` vs Strict `KAPPA_U16 = 32768`, `0`-rao drift).
   - **Slide 05**: VeriSubnet V2.2 Four-Layer Unified Architecture (`O(1)` PoI + Anti-Relay + `CRv3`/`RFC-6962` + Live Yuma Scanner).
   - **Slide 06**: Multi-Process TCP Benchmarks & `17/17` Adversarial Defense Matrix (`4.89x` `O(1)` speedup, `87.658 ms` vs `17.933 ms`, `12/12` honest PASS, `6/6` relay blocked, `6/6` logits blocked, `5/5` HTTP/CRv3 probes blocked).
   - **Slide 07**: Live Strict-CSP Dual-App Suite (`docs/index.html` + `docs/yuma-scanner.html`) & `150s` Demo Video (`UNNbrVRaxb_lTiMeST9JX.mp4`).
   - **Slide 08**: Clean-Room Verification (`41/41` Unified Tests + `22/22` Zero-Dep Stdlib Suite, `13/13` SSRF blocks, Python <-> Node.js V8 BigInt parity, Live Testnet RPC cross-checks `#8,737,217` / `#8,738,541`).
   - **Slide 09**: Track 1 (`$11k`) + Track 2 (`$3k`) Ecosystem Impact Across Bittensor dTAO.
   - **Slide 10**: Testnet Registration Path, Roadmap & Honest Scope Disclosure.
4. `README_PITCH_DECK.md` -- This manifest & verification specification.
5. `LICENSE` -- MIT License (`4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`).
6. `SHA256SUMS.txt` -- Canonical SHA-256 manifest covering all `14` payload files (`sha256sum -c SHA256SUMS.txt`).

---

## 2. Honest Testnet & Mainnet Scope Disclosure

- **`live_finney_census_block`**: `9800186` (`0x9589fa`, block hash `0xc4dedf0fe90244507f3e0156d1642da21bdcbd216608b58479e49395e89e3296`, snapshot SHA-256 `0bfb52dd8dab22f5ddf255eca36dc98b6d995939c22c69b61852e587214f102f`)
- **`testnet_crosscheck_blocks`**: `8737217` (`782` subnets, `21` peers) & `8738541` (`784` subnets, `23` peers) via `https://test.finney.opentensor.ai:443`
- **`read_only_rpc_audit`**: `true`
- **`local_tcp_multiprocess_verified`**: `true` (`4` live OS subprocesses over localhost HTTP/1.1 TCP)
- **`live_testnet_netuid_registered`**: **`false`** (requires claiming free `testTAO` via the official Bittensor Discord `#testnet-faucet` and running `bash register_testnet_netuid.sh`)
- **`live_mainnet_tao_claimed`**: **`false`** (`0` fabricated tx hashes, `0` on-chain extrinsics broadcast by this repository)
