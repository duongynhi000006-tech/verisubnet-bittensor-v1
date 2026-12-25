# VeriSubnet V2.3 -- Strict-CSP GitHub Pages Portal Upgrade

Non-conflicting live overlay upgrading the VeriSubnet GitHub Pages portal (`docs/index.html` and `docs/yuma-scanner.html`) for the **HackQuest 2026 Bittensor Global Hackathon**.

## What Upgraded in V2.3

1. **True Zero-Inline Strict-CSP (`default-src 'self'`)**:
   - Upgraded `docs/_headers` and both HTML pages (`docs/index.html`, `docs/yuma-scanner.html`) from `'unsafe-inline'` to strict zero-inline CSP (`script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';`, with `frame-ancestors 'none'` enforced via HTTP `_headers`).
   - Extracted all styles into shared `docs/styles.css` and all scripts into `docs/lib/verisubnet-crypto.js`, `docs/explorer-app.js`, and `docs/yuma-scanner-app.js` using 100% safe DOM APIs (`createElement` / `textContent` / `replaceChildren` -- zero `innerHTML`, zero `eval`, zero external CDNs, zero inline event handlers).
2. **100% V2.1 & V2.2 Functionality Preserved**:
   - **`docs/index.html`**: 6-Layer int32/int64 Transformer PoI inspector (24 recorded TCP Axon/Dendrite RPCs), live pure-JS FIPS 180-4 SHA-256 RFC-6962 inclusion (Leaf 0 -> Root), append-only consistency (Mid-6 -> Final-12), and 1-bit tamper rejection, 6/6 Anti-Relay & Red-Team Attack Lab, BigInt Fixed-Point Yuma (`0`-rao drift) simulator, and Testnet RPC receipt (`Block #8,737,217`, `782` subnets).
   - **`docs/yuma-scanner.html`**: Live Finney Block `#9,800,186` (`128`-subnet Nakamoto-50 census: `83/128 = 64.8%` Nakamoto-50=1, `44/128 = 34.4%` Nakamoto-50=2, `1/128 = 0.8%` SN61 RedTeam), clickable `16`-subnet cartel-risk leaderboard (`963,039.5 TAO` pooled, now with antitrust **HHI bps**), BigInt `Kappa=32767 vs 32768` 50% tie boundary lab, top on-chain validators, and `13/13` SSRF allowlist shield.
3. **Integrated `verisubnet-audit v2.3.0` CLI & Interactive OASIS SARIF v2.1.0 (`41`-Finding) Browser Explorer**:
   - Filter all `41` deterministic SARIF findings (`15 error / 26 warning`) by rule (`VS-YUMA-001` [9], `VS-YUMA-002` [6], `VS-YUMA-003` [10], `VS-YUMA-004` [16]), level (`error` / `warning`), or instant subnet/fingerprint search (`SN64`, `Chutes`, SHA-256 substring).
   - Click any finding to inspect its exact SHA-256 `partialFingerprints.primaryLocationLineHash`, `HHI (bps)`, `Stake Gini`, `Nakamoto-50`, `Top-1 / Top-3`, and `Kappa` 50% tie boundary gap, or jump straight into the BigInt Cartel Lab for that subnet.
   - Includes copy-ready `verisubnet-audit v2.3.0` CLI commands and the verified offline `--testnet-dry-run` CRv3 / 4-layer Neural PoI / SS58 prefix-42 pre-flight receipt.
4. **Embedded `300-DPI` Finney Census Figure & Verified Judge Artifact Links**:
   - Directly embeds `./media/fig_yuma_finney_128subnet_census_300dpi.png` (`3600x2100 @ 300 DPI`, SHA-256 `b1e7c4a591095147ac90ee1c75262b692c9644cb629e42d2f346acc59fb48a5f`) on both `docs/index.html` and `docs/yuma-scanner.html`.
   - Direct verified GitHub blob links to [`deck/verisubnet_v22_bittensor_judge_deck.pdf`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v22_bittensor_judge_deck.pdf), [`README_AUDIT_CLI.md`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_AUDIT_CLI.md), and [`README_PITCH_DECK.md`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/README_PITCH_DECK.md).

## Non-Conflicting Live Repository Overlay

This stage intentionally omits root `README.md` (documenting itself in `README_PAGES_V23_UPGRADE.md`) and `.github/workflows/*`, preserves the verbatim MIT `LICENSE` (`4955bfca...`), and uses identical bit-exact `docs/media/fig_yuma_finney_128subnet_census_300dpi.png` (`b1e7c4a5...`), allowing clean `docs/` overlay onto `duongynhi000006-tech/verisubnet-bittensor-v1` `main` without overwriting existing repo root docs or root `SHA256SUMS.txt`.

## Offline Verification & End-to-End Testing

```bash
# 1. Verify pinned SHA-256 checksums
sha256sum -c SHA256SUMS.txt

# 2. Run Strict-CSP, zero-inline, DOM-ID coverage & pin auditor
python3 scripts/verify_v23_pages_release.py

# 3. Run read-only portal data invariant check
python3 scripts/build_v23_pages_data.py --verify-only

# 4. Run full unittest suite (includes Node.js V8 SHA-256, RFC-6962, SSRF & BigInt Yuma parity)
python3 -m unittest discover -s tests -v

# 5. Run offline headless Chromium Playwright E2E on both index.html and yuma-scanner.html
python3 scripts/playwright_e2e_v23_pages.py
```

## Honest Scope Disclosure

- `live_finney_census_block = 9800186` (`read_only_rpc_audit = true`, `128` active subnets, `16` flagship audits)
- `testnet_crosscheck_blocks = [8737217, 8738541]`
- `local_tcp_multiprocess_verified = true` (`12/12` honest, `17/17` live attacks blocked, `4.89x` O(1) speedup)
- `live_testnet_netuid_registered = false` (awaits free Discord `#testnet-faucet` `testTAO`)
- `live_mainnet_tao_claimed = false`
- `fabricated_tx_hashes = 0`
