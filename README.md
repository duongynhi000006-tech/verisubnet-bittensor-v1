# VeriSubnet V2.6 -- 64-Miner Byzantine Stress-Hardened Bittensor Subnet, O(1) vs O(L) PoI, OASIS SARIF 2.1.0 & Zero-Injection CI Gate

**HackQuest 2026 Bittensor Global Hackathon ($17,000 USDC)** | **Track 1: Build a Subnet ($11,000)** & **Track 2: Developer Tools & Infrastructure ($3,000)**
**License**: [MIT](LICENSE) | **Author**: Nguyen Quang Huy | **Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`

---

## Judge Quickstart (All Live Verified V2.6 Flagship Artifacts)

| Judge Artifact | Live Link / Repository Path | Key Verification Pin |
| :--- | :--- | :--- |
| **1. Strict-CSP V2.6 Stress, PoI & SARIF Portal** | https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/ ([`docs/index.html`](docs/index.html)) | Zero-inline `default-src 'self'`, `0` CDN, `6,400` events, `41` SARIF findings (`77ccc7f5...`) |
| **2. V2.6 Flagship 10-Slide Pitch Deck (PDF)** | [`deck/verisubnet_v26_hackquest_pitch_deck.pdf`](https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1/blob/main/deck/verisubnet_v26_hackquest_pitch_deck.pdf) | `1440x810pt` pure-vector PDF (`2,592,995 B`, `f6253595...`), clickable `/URI` links |
| **3. V2.6 64-Miner x 100-Tempo Stress & SARIF CI Action** | [`action.yml`](action.yml), [`README_V26_STRESS_AND_CI.md`](README_V26_STRESS_AND_CI.md), [`tools/verisubnet_v26_adversarial_stress_bench.py`](tools/verisubnet_v26_adversarial_stress_bench.py) | `6,400` events (`fcd8049c...`), `0.000000 TAO` cartel drain, `0`-rao drift, `41` Finney SARIF (`b7161680...`), zero-injection `action.yml` (`a91f93d0...`) |
| **4. V2.6 Publication Figures (3600x2100 @ 300 DPI)** | [`media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png`](media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png) & [`media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png`](media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png) | `pHYs 11811x11811` (`8f83a3fc...` & `cb359b22...`), mirrored in `docs/media/` |
| **5. Live Finney Yuma Scanner & SARIF UI** | https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html#sarif ([`docs/yuma-scanner.html`](docs/yuma-scanner.html)) | Block `#9,800,186`, `83/128` subnets `Nakamoto-50=1`, `963,039.5 TAO` audited |
| **6. Hosted 150s Product Demo Video (1080p)** | https://assets.hackquest.io/hackathons/projects/demoVideo/Te8PwqKWC6hzQrYAVTuxb.mp4 | `150.0s`, `1920x1080`, `9,236,891 B` (`226921bf...`) |
| **7. V2.5 Live Multi-Node Loopback E2E & 30B SCALE** | [`tools/verisubnet_v25_live_e2e_protocol.py`](tools/verisubnet_v25_live_e2e_protocol.py) ([`README_VALIDATOR_MINER_E2E.md`](README_VALIDATOR_MINER_E2E.md), [`docker-compose.localnet.yml`](docker-compose.localnet.yml)) | `1` Val + `4` live HTTP miners, `[65535,62556,59577,0]` (`0` TAO colluder), `30 B` SCALE (`6d0dc308...`) |
| **8. V2.4 Testnet SCALE/RPC Verifier & V2.3 Audit CLI** | [`tools/verisubnet_testnet_onchain.py`](tools/verisubnet_testnet_onchain.py), [`packages/verisubnet-audit/`](packages/verisubnet-audit/) | Live read-only Testnet Block `#8,740,118` (`specVersion=602`, `56B u64` Account), zero-dep PEP 517 CLI |

> **Explicit Honest Deployment & Verification Scope Disclosure**:
> `local_deterministic_64miner_100tempo_stress_verified = true`, `local_loopback_http_e2e_verified = true`, `read_only_rpc_audit = true`, **`live_testnet_netuid_registered = false`**, **`live_mainnet_tao_claimed = false`**, **`onchain_extrinsics_broadcast = false`**, **`fabricated_tx_hashes = 0`**, `paid_gpu_usd = $0.00`.
> All Finney (`#9,800,186`) and Testnet (`#8,737,217`, `#8,738,541`, `#8,740,118`) telemetry was queried via read-only HTTPS JSON-RPC against official Opentensor endpoints (`specVersion=602`). All 64-miner x 100-tempo stress proofs, `O(1)` vs `O(L)` scaling runs, `272`-byte SCALE roundtrips, RFC-6962 proofs, and V2.5 loopback HTTP tests execute deterministically offline with `0` PyPI dependencies.

---

## 1. V2.6 Quantitative Highlights: 64-Miner x 100-Tempo Stress & O(1) Scaling

![Figure 1 (300 DPI): VeriSubnet V2.6 64-Miner x 100-Tempo 5-Attack Defense and O(1) vs O(L) PoI Scaling](media/fig1_verisubnet_v26_stress_and_oi_scaling_300dpi.png)

| Simultaneous Attack Vector (`6,400` Events, Core `fcd8049c...`) | Adversarial Pressure (`100` Tempos) | Defense Mechanism | Measured Outcome |
| :--- | :--- | :--- | :--- |
| **1. `28%`-Stake Cartel Collusion** | `2` cartel vals (`28k/100k TAO`), `200` CRv3 reveals, `1,200` lazy proofs | `O(1)` PoI slash + strict `KAPPA_U16=32768` (`3,600` clips) | **`0.000000 TAO` drain** (`11.480000 TAO` prevented, `0.0%` trust) |
| **2. Adaptive Sybil Relay Theft** | `6` Sybil miners x `100` tempos (`600`: `204` relay + `198` `H_0` + `198` logits) | Hotkey-bound `H_0`, per-layer `VS25_SALT`, Fiat-Shamir preimage | **`600 / 600` (`100.0%`) blocked**, `0` rao Sybil emission |
| **3. CRv3 Delayed / Mismatched Reveal** | `100` faulty reveals (`34` early, `33` expired, `33` bad digest) | Strict block-window bounds + constant-time BLAKE2b-256 (`600/600` honest) | **`100 / 100` (`100.0%`) rejected**, `0` corrupted weights |
| **4. Weight-Copying Front-Run** | `100` attempts (`50` SS58 replays + `50` post-reveal commits) | `validator_ss58` commit domain sep + CRv3 timelock (`129,557` L1 div) | **`100 / 100` (`100.0%`) blocked** |
| **5. `Kappa=0.50` Boundary Tie (`32767` vs `32768`)** | Exact `50.00%` split (`50k` vs `50k TAO`), `64` miners x `100` tempos | `32768` clips `31,200` cells (`100/100` deadlocks) + PoI tie-break | `32767`: **`20.501242 TAO`** vs `32768`+PoI: **`0.000000 TAO`** (`0`-rao drift) |

### Exact `O(1)` vs `O(L)` Quantized Transformer PoI Scaling (`L = 6, 12, 24`)

- **Constant Verifier Work (`O(1)`)**: `5,568` integer MACs, `1` spot-checked layer, `7` SHA-256 ops across every depth (`10/10` honest, `10/10` relay blocked, `10/10` lazy-skip blocked at `L=6/12/24`).
- **Linear Miner Work (`O(L)`)**: `32,768` (`5.89x`) -> `65,408` (`11.75x`) -> `130,688` (`23.47x`) integer MACs (`6.00x / 12.00x / 24.00x` exact layer work).
- **Observational VPS CPU-Median Scaling (`time.process_time()`)**: Miner `11.7632 ms -> 27.2507 ms -> 37.8784 ms` vs Flat Verifier `2.2647 ms -> 2.6142 ms -> 1.9526 ms` = **`5.194x -> 10.424x -> 19.399x`**.
- **Emission Conservation, SCALE & RFC-6962**: `100.000000 TAO` (`18` Owner / `41` Honest Val / `41` Honest Miner / `0` Cartel, `0`-rao drift), `100/100` `272`-byte SCALE `mode=1` roundtrips, `100`-leaf RFC-6962 root `e52b9a09908c1fb1...`.

---

## 2. Live Finney Block `#9,800,186` OASIS SARIF 2.1.0 & Zero-Injection `action.yml`

![Figure 2 (300 DPI): VeriSubnet V2.6 Finney Block 9,800,186 16-Subnet 41-Finding SARIF 2.1.0 Distribution and Zero-Injection CI Gate](media/fig2_verisubnet_v26_finney_sarif_and_ci_gate_300dpi.png)

- **Finney Census (`Block #9,800,186`, `specVersion=602`, `963,039.5 TAO` across `16` flagship subnets)**: `83/128` (`64.8%`) subnets have `Nakamoto-50 = 1`; `44/128` (`34.4%`) have `Nakamoto-50 = 2`; only `1/128` (`SN61 RedTeam`) reaches `3`.
- **Strict OASIS SARIF 2.1.0 (`b71616808753...`)**: **`41` real findings** (`9` CRITICAL `VS-YUMA-001`, `6` HIGH `VS-YUMA-002`, `10` HIGH `VS-YUMA-003`, `16` MODERATE `VS-YUMA-004`; `15 error / 26 warning`) with `ruleIndex`, numeric `security-severity`, `external/cwe/cwe-*`, 1-based regions, and 64-hex `partialFingerprints`.
- **Zero-Injection Composite Action (`action.yml`, `a91f93d0...`)**: `100%` `env:`-only shell input binding, strict bash arrays, fail-closed `rc=2` allowlists, and post-export `--validate-sarif` before uploading to `github/codeql-action/upload-sarif@v3`.

---

## 3. Offline Clean-Room Verification

```bash
# 1. Verify V2.6 64-miner x 100-tempo stress benchmark bit-exact (0 PyPI deps)
python3 -O -B -W error tools/verisubnet_v26_adversarial_stress_bench.py \
  --verify-report benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json

# 2. Validate strict OASIS SARIF 2.1.0 Finney report (41 findings)
python3 -O -B -W error tools/verisubnet_v26_sarif_exporter.py \
  --validate-sarif benchmarks/verisubnet_v26_finney_code_scanning.sarif.json

# 3. Verify V2.6 Strict-CSP Portal, 10-Slide Pitch Deck PDF & 300-DPI Figures
python3 -O -B -W error scripts/verify_v26_flagship_sync.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v26_flagship_deck_and_pages_sync.py" -v
```

*(See [`README_V26_PAGES_AND_DECK.md`](README_V26_PAGES_AND_DECK.md) and [`README_V26_STRESS_AND_CI.md`](README_V26_STRESS_AND_CI.md) for complete documentation. Reference CI workflow stays outside `.github/workflows/` for fine-grained PAT compatibility.)*
