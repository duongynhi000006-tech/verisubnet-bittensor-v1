# VeriSubnet V3.8.0 -- 60-Second HackQuest 2026 Bittensor Showcase Video Pack (60+ Rules Milestone)

Broadcast-grade **exact 60.00-second (`1,800` frames @ `30/1 fps`, `1920x1080`, `H.264 yuv420p` + `AAC 48 kHz stereo`, `+faststart`, `<= 5 MiB`)** showcase video pack for the **HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` total / Track 1 `$11,000 USDC`)**, completing the synchronized **VeriSubnet V3.8.0 Triad** anchored 1:1 to **LIVE shipped `main` Core (`14dad38d`)** and **LIVE Strict-CSP Pages & 10-Slide 0-Raster Deck (`89de6095`, `HTTP 200`)** -- built offline with `$0.00` paid GPU and `$0` Flow/external media APIs.

---

## 1. Upstream Provenance & Honest Git Release State

- **Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1` (`MIT`, `LICENSE` `4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`)
- **Author**: Nguyen Quang Huy
- **Honest Git State (`1:1` LIVE `V3.8.0` Core + Pages on `main` vs Staged 60s Showcase Video)**:
  - LIVE `VeriSubnet V3.8.0` Core on `main`: `14dad38d` (`14dad38d5c53ffa41c1d3004850f1daa478da8a1`, `62` OASIS SARIF v2.1.0 rules / `277` Finney findings / `194/194` core tests / `50`-mode zero-injection `action.yml` / Day-1 `TMPDIR` guard)
  - LIVE `VeriSubnet V3.8.0` Strict-CSP Pages & 10-Slide 0-Raster Deck (`HTTP 200`): `89de6095` (`89de60959d60d14e0662b58b2d7b70c88e490f76`, `https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/`)
  - Staged overlay: this 60s `V3.8.0` Showcase Video pack is offline-verified and staged pending dual-gate promotion (NOT yet pushed to GitHub).
- **Live 150s Technical Walkthrough (HackQuest)**: `https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4`
- **Pinned LIVE `VeriSubnet V3.8.0` Core Receipts (`14dad38d`, `197` Tracked Files)**:
  - Finney Block `#9,803,883` Snapshot: `ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`
  - Core `SHA256SUMS.txt`: `63d9f569df95e3f04edda21a928b773122654a545d2f9a1901b15883ac554cf1`
  - 5-Suite Audit Report: `31ca7339605a7f5744fe07d8342a927a8e5e03037d72761b9e1f7856d868d0ff`
  - Deterministic Core Digest: `4a5ac34f20b0113020debc613da01ec05e7df3259b32078ffcc144cbdc1aa167`
  - 62-Rule / 277-Finding Finney SARIF 2.1.0: `0d95fe417c82a5a24e4b18e17add6b4c40d8a2f371c45d9f2db9cdeab617101d`
  - Real GNU `patch -p1` Unified Diff (`5 -> 0`): `3b20b55ac6cd342b5e01a36e672d9fba5b769b415efd125354a70b5d76e9f08a`
  - 50-Mode Zero-Injection `action.yml`: `60f4b570c52096b012f06ca58c632840458d1e7f7a09cfac746b9a33c57b9637`
- **Pinned LIVE `VeriSubnet V3.8.0` Pages & Deck Receipts (`89de6095`, `HTTP 200`)**:
  - `SHA256SUMS_V38_PAGES.txt` (`pre21`): `e6ab1c386a2a0394fa7a8880fd4c5e90ae5db9643e50d70284ce29bc2847ff10`
  - `docs/data/v38_portal_data.json`: `0a3d17e1b871bdd1dcf0a308aef3ac004de9466149a9dfb1f0d6ee34419641d4`
  - `deck/verisubnet_v38_bittensor_hackathon_deck.pdf` (`0` rasters): `f2e68ed994298a8a0d66e44d2b3c84d235d4e70ccc649dcdf67f568885a64fd4`
  - `media/fig1_verisubnet_v38_xstake_pow_dissolve_hyper_300dpi.png`: `f64b2ba1b5a5d0d1391de9ffe1ca3229283e5416acf9e374735bec86c62d516d`
  - `media/fig2_verisubnet_v38_evm_62rule_sarif_and_patch_300dpi.png`: `3dfb91094b2469af1eab479d94f99e39534b1a6428f7cd85f8af949f14023a48`

---

## 2. Verified `VeriSubnet V3.8.0` Technical Receipts Featured in the 60s Showcase

- **60+ Rules Milestone**: `62` OASIS SARIF v2.1.0 rules across `13` releases (`V2.6..V3.8`) flagging `277` Finney Block `#9,803,883` findings (`169` CRIT / `92` HIGH / `16` MOD / `0` LOW; `+28` V3.8; `SN61 RedTeam` cleanly unflagged on all 5 V3.8 rules).
- **Exact Integer Rao & Wei Defense**: `320/320` attacks blocked (`80/80` compliant controls accepted, `0` FP), reducing simulated exposure from **`112,840.394082676 TAO`** (`112,840,394,082,676 rao`) -> **`0 rao`** across `VS-V38-001` (`transfer_stake`/`swap_stake`), `VS-V38-002` (`pow_register`), `VS-V38-003` (`dissolve_network`/`set_subnet_locked`), `VS-V38-004` (Hyperparameter Poisoning), and `VS-V38-005` (Subtensor EVM `evm_withdraw`/`eth_chain_id` EIP-155 + secp256k1 Low-S + exact `10^9` `wei -> rao`, `0 wei` drift, `0` DNS/socket).
- **Zero-Overlap Autofix & Clean-Room Suite**: Real GNU `patch -p1` reduces `vulnerable_subnet_v38` findings **`5 -> 0`** (`5` files / `5` hunks, `5/5` `py_compile`, `0` FP on `safe_subnet_v38`, `0` cross-overlap across `V2.9..V3.8`), `194/194` cumulative core tests (`0` PyPI deps), `50`-mode zero-injection `action.yml`, Day-1 `TMPDIR` hardening, Pure-JS `RFC-6962` Merkle Verifier, and `64-bit BigInt` Yuma Lab (`Kappa 32767 vs 32768`).

---

## 3. Deliverables & Cryptographic Pins (`17` Tracked Files + `SHA256SUMS.txt`)

| Artifact | Spec | SHA-256 |
| :--- | :--- | :--- |
| `media/verisubnet_v38_60s_showcase_video.mp4` | `1920x1080`, `30/1 fps`, `60.00s` (`1,800` frames), H.264/AAC `+faststart`, `3,220,464 B` (`3.07 MiB <= 5 MiB`), Piper TTS `1.013x` `-18..-16 dBFS` (`0.0s` truncation, `-70.0 dB` tail) | `53ff10024decbe7ddc78c6b13e935d03ef475a7a104e38875205760c9433b8cf` |
| `media/contact_sheet_verisubnet_v38_60s_8beats_1920x1080.png` | `1920x1080` `4x2` 8-Beat Contact Sheet extracted from final MP4 | `0e31f9dcbc4eb756e31f265971cc09c75abcd13b1af222fb2d7e7ea531c728cd` |
| `media/keyframe_vs38_01_cover_62rules_live_89de6095.png` | `1920x1080` Beat 01 Keyframe (1:1 LIVE v3.8 / 60+ Rules Cover) | `8072b6931cf9c0de0f9e6ea12d463ac45c9608cb86fd088b25e04ccb2f349131` |
| `media/keyframe_vs38_02_5suites_112k_tao_to_zero_rao.png` | `1920x1080` Beat 02 Keyframe (5 Suites `VS-V38-001..005` / `112.8k TAO -> 0`) | `404da291f6daa53540b31336b711a891142d350ccd860ac470d1c11d3693bbb1` |
| `media/keyframe_vs38_03_live_cli_194_tests_and_patch_5to0.png` | `1920x1080` Beat 03 Keyframe (Live `194/194` Tests + `5 -> 0` Terminal) | `91150f21a01ee1e8d7cb82df09df5b42fa88d62fcb8aea3d7db0ce2d2a748a58` |
| `media/keyframe_vs38_04_fig1_300dpi_and_16pool_finney_matrix.png` | `1920x1080` Beat 04 Keyframe (300-DPI Fig 1 + 16-Pool Finney Matrix) | `59e14cb9fa8aa150390c4d6263b14ef779142f311bb6d521ea0a483da718ddbb` |
| `media/keyframe_vs38_05_live_workbench_62r_277f_sarif_16pills.png` | `1920x1080` Beat 05 Keyframe (LIVE v3.8 Workbench `62R/277F` + 16 Pills) | `2f7e15280da6849626eb368be39de47111c5ba3c670b2c2744d3dac5532ac429` |
| `media/keyframe_vs38_06_live_workbench_5to0_autofix_50mode_ci.png` | `1920x1080` Beat 06 Keyframe (LIVE v3.8 `5 -> 0` Autofix + `50`-Mode CI) | `c7d08f7b3c3aa8e2d8203425bca060e4c72b8fcb7a1bc58c4a75938a3513a1b2` |
| `media/keyframe_vs38_07_live_rfc6962_merkle_and_bigint_yuma.png` | `1920x1080` Beat 07 Keyframe (Live Pure-JS `RFC-6962` + `BigInt` Yuma) | `db59c33eb0bb2bd047f346cf5fbe84e741423846a7051d6c5a14d57297a4507a` |
| `media/keyframe_vs38_08_1to1_live_triad_and_honest_scope.png` | `1920x1080` Beat 08 Keyframe (1:1 LIVE Triad & Honest Scope Closing) | `b27e39e11aac5521fc960db506528ffdef3211a47108cba0bc679a8f385388c8` |
| `verisubnet_v38_60s_captions.srt` | Synchronized 8-cue monotonic SubRip captions (`00:00 -> 01:00`, every cue `6.73s..8.47s`) | `0cc0615da1868822e567c69027e32fbba6b080aaab5d0f7988c3dab3ebc2c42e` |
| `VERISUBNET_V38_60S_SCRIPT.md` | Full 8-beat voiceover script, timestamps & honest scope disclosure | `b686fe27ff2b57787dcc24f8406270dff3fe2e199fc17b023f524753655bf088` |

---

## 4. Reproducible Offline Verification & Zero-Collision Overlay Rule

```bash
# Verify the sealed pack (zero writes to stage directory, 100% pure Python stdlib + ffprobe/ffmpeg)
python3 -O -B -W error scripts/verify_verisubnet_v38_60s_video.py

# Run the clean-room unit & adversarial negative test suite (incl. Day-1 TMPDIR/TEMP/TMP guards)
python3 -O -B -W error -m unittest discover -s tests -p "test_*.py" -v

# Verify SHA256SUMS.txt (when deploying onto the live repo alongside Core/Pages, pass --rename-sums SHA256SUMS_V38_VIDEO.txt)
sha256sum -c SHA256SUMS.txt
```

---

## 5. Explicit Honest Simulation Scope Disclosure

- **Classification**: `LOCAL_SIMULATION_BENCHMARK` anchored to read-only Finney Mainnet Block `#9,803,883` (`ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972`).
- **On-Chain & Zero-Day Flags**: `live_mainnet_tao_claimed = false` | `live_testnet_netuid_registered = false` | `testnet_deployed = false` | `onchain_extrinsics_broadcast = false` | `claimed_zero_days = 0` | `fabricated_tx_hashes = 0` | **Paid GPU Spend**: `$0.00` | **Flow Credits**: `$0`.
- **Git State**: `VeriSubnet V3.8.0` Core (`14dad38d`) and `VeriSubnet V3.8.0` Strict-CSP Pages/Deck (`89de6095`, `HTTP 200`) are LIVE in 1:1 parity on `main`; this 60s showcase video overlay is offline-verified and staged pending dual-gate promotion.
