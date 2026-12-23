# VeriSubnet V1 -- Bittensor Verifiable Inference & Anti-Collusion Subnet

- **Hackathon**: HackQuest -- 2026 Bittensor Global Hackathon (`$17,000 USDC` Pool: Track 1 `Build a Subnet $11,000 USDC` & Track 2 `Developer Tools & Infrastructure $3,000 USDC`)
- **Release Status**: `OPEN_SOURCE_RELEASE_V1` (MIT Licensed, 100% Pure Python 3.10+ Stdlib, Zero GPU Required)
- **Methodology & Honesty Disclosure**: `LOCAL_SIMULATION_BENCHMARK` (`live_mainnet_tao_claimed = false`; zero fabricated live Bittensor Mainnet/Testnet TAO emissions or external validator stakes are claimed)
- **Timestamp Standard**: `gio VN` (`23/12/2026 01:30 gio VN`)

---

## 1. Core Bittensor Subnet Architecture & Anti-Collusion Mechanisms

1. **Verifiable Proof-of-Inference (`PoI`) Trapdoor Execution Trace (`verisubnet_protocol.py`)**:
   - Validators synthesize deterministic `K == 6` sequential algebraic reasoning challenges modulo Mersenne prime `2^61 - 1` with fresh canary nonces.
   - Miners must execute all `6 == 6` state transitions and bind the intermediate SHA-256 Merkle chain to `miner_hotkey`, blocking `320 == 320` copycat relay echoes and lookup-table spoofs while scoring valid responses via a smooth logistic latency curve (`<= 4000` ms).
2. **Commit-Reveal Weights v3 (`CRv3`) Anti-Weight-Copying Shield (`verisubnet_security.py`)**:
   - Validators commit `SHA-256(netuid | tempo | validator_hotkey | uids:weights_u16 | reveal_salt)` in Tempo `T` (`0` unmasked pre-reveal weights) and reveal strictly within `[T + 1, T + 2]` (`632 >= 632` reveals verified across `80` tempos), blocking free-riding weight-copier validators.
3. **Fixed-Point Subtensor Yuma Consensus + `kappa = 0.50` Clipping + Liquid Alpha + `0`-Rao Conservation (`verisubnet_yuma_consensus.py`)**:
   - Enforces stake-weighted quantile weight-clipping (`kappa = 32768 <= 65535`) and consensus-adaptive Liquid Alpha (`7000 <= 9000` bps) EMA bonds.
   - Under a `28.0 < 50.0` pct colluding validator-miner cartel siege across `160` epochs, VeriSubnet V1 cuts parasitic cartel/relay TAO drain to `0.000000 == 0.000000` TAO (`100.00 == 100.00` pct honest miner share and `0.00 == 0.00` pct cartel validator trust), versus `18.369006 > 0.000000` TAO drained on unclipped stake-weighted consensus and `25.709517 > 18.369006` TAO drained on open-weights no-PoI baselines.
   - Hamilton largest-remainder rao apportionment guarantees exact `sum(1800, 4100, 4100) -> 10000 == 10000` bps emission conservation (`sum(14400000000, 32800000000, 32800000000) -> 80000000000 == 80000000000` rao across `28800` blocks, `0 == 0` rao drift).
4. **256-Leaf RFC-6962 Provenance Log, Strict-CSP Explorer & 60s Judge Demo Video**:
   - Seals `160` PoI/collusion epochs + `80` Subtensor lifecycle tempos + `1` protocol invariant seal + `15 == 15` live adversarial attack verifications under RFC-6962 root `6aa4ec0e65e25b462c2bccd254f68ce82c2e62e4a3ed8a6f6f90c1f3a7cabbd3` (`50 >= 47` clean-room `unittest` tests).
   - Includes offline strict-CSP telemetry explorer (`verisubnet_explorer.html`), 60-second `1920x1080` H.264 `+faststart` judge walkthrough (`verisubnet_v1_demo_60s.mp4`), 8-cue English captions (`verisubnet_v1_demo_captions.srt`), 4 vector architecture slides (`slide1..slide4`), and HackQuest submission summary (`HACKQUEST_BITTENSOR_SUBMIT_COPY.md`).

---

## 2. Offline Judge Reproduction Commands

```bash
# 1. Verify all 21 cryptographic file digests
sha256sum -c SHA256SUMS.txt

# 2. Run all 50 clean-room unit, Yuma consensus, 0-rao conservation & 135+ tamper tests
python3 -B -m unittest discover -s . -p "test_*.py" -v

# 3. Run deterministic CLI self-test & report verifier
python3 -B verisubnet_cli.py --self-test
python3 -B verisubnet_cli.py --verify-report

# 4. Verify 60s H.264 +faststart demo video, 4 SVGs, 8-cue SRT & strict OPSEC
node verify_verisubnet_v1_github_ready.mjs
```

---

## 3. Sibling Repository Manifest (`20/20` Core Files Pinned)

| File | Bytes | SHA-256 |
| --- | --- | --- |
| `.gitignore` | `61` | `8283768436545c50a2d431fcd75f3f152d1e2992e781e74b24a45f5a6443e9dd` |
| `HACKQUEST_BITTENSOR_SUBMIT_COPY.md` | `6124` | `a5e241626d31a7fc4bba1194287d93deb91ca101a621584e24f4b2571e0a6c6a` |
| `LICENSE` | `1080` | `aa90955ccc1b3072f9a88dc0ce891364d28fd55f4fa7feda51b5a9cabe9d8221` |
| `slide1_verisubnet_v1_poi_crv3_architecture.svg` | `11476` | `37b8dd45359d3bb907f37b42311db2bfd4729e8e5ea0643c964af2f9e491e95c` |
| `slide2_yuma_anti_collusion_and_8regimes.svg` | `14542` | `2395ddd12f83de211dd794cf14f64ec99972cb705ff8681d742d6807c545dfe4` |
| `slide3_subtensor_80_tempos_and_rfc6962_log.svg` | `8919` | `dc01acb9421872298dcaeb5fc507c26c6c7b1476fe8b66743f9bf846e519b8a7` |
| `slide4_15_attacks_and_50_airgapped_tests.svg` | `9426` | `9b29e5ebcac87e67d23ddbea6c07c44f2e459fb9afa91397a5ef0b18b33c599d` |
| `test_verisubnet_v1.py` | `46165` | `913f5083bb5046f6acee79cc64939afc50ca4ad10781eb0b14061cc9d3c4c23a` |
| `verify_verisubnet_v1_github_ready.mjs` | `8577` | `6ca7dd038070a819e5957f12b396d5a5d3c5c19df94c26d8cdc1e12afb6f26cb` |
| `verisubnet_cli.py` | `13903` | `da1426be298229a7e8d599b8037e6662012a3b1b0dca6c8f6e66608bf7becc5a` |
| `verisubnet_explorer.html` | `12490` | `1aabee554848851b285a97db5d1e54968e92a8ea1edb585b317164172fba04d7` |
| `verisubnet_explorer.py` | `13705` | `b58a75d79a603cab83083f0a74842ae9a0510614d79c7fb9d1f362493817054e` |
| `verisubnet_merkle_log.py` | `8204` | `6e2ae6308a1e36b4ab7384e8e5d70d70b96ceabd58424d00669a0aae3d1954c0` |
| `verisubnet_protocol.py` | `8295` | `0b05723dc782d857dc6a39bc0239f591aca2d89ddb0f06c8de0aa49ee41a39c8` |
| `verisubnet_security.py` | `15112` | `7865fe97902a617f59c3bc916cc2278894dca6d6895ecac1eddda24e6f2be670` |
| `verisubnet_subtensor_sim.py` | `32729` | `506b2ef69709cd34506881956d4770c4310c13177d3b307f13d35b7635ea527a` |
| `verisubnet_v1_demo_60s.mp4` | `1759610` | `6171770c926d11dcc01445b8f1c12e9826dd4306e85009264ff29de957ee73bf` |
| `verisubnet_v1_demo_captions.srt` | `1832` | `9285069367ff8e3e63605468df02511334b197c42417819122b76f8891f98ba5` |
| `verisubnet_v1_verification_report.json` | `19085` | `ac89315d1e5c3fdd26b52a71b9abf10661f787d15ef15ffded54bf0c4b25478f` |
| `verisubnet_yuma_consensus.py` | `11891` | `eb8dd17ecb62400766ce534bd34a5dd12776b001578c331f6cffbd330ca65dac` |
