# VeriSubnet V2.6 -- 100-Tempo / 64-Miner Byzantine Adversarial Stress Benchmark, Strict OASIS SARIF 2.1.0 Exporter & Zero-Injection GitHub Action

- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` Pool | Track 1: Build a Subnet `$11,000 USDC` + Track 2: Developer Tools & Infrastructure `$3,000 USDC`)
- **Public Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
- **Runtime**: 100% Python 3.10+ standard library (`0` third-party PyPI dependencies, `0` external network calls required, `$0.00` GPU spend)
- **Author**: Nguyen Quang Huy | **License**: [MIT](LICENSE)

---

## 1. Honest Deployment & Verification Scope Disclosure

- **`local_deterministic_64miner_100tempo_stress_verified`**: **`true`** (all `6,400` miner weight events across `64` miners and `100` tempos execute full quantized `6`-layer PoI, `O(1)` Fiat-Shamir spot-checks, CRv3 commit-reveal, `272`-byte SCALE `SubtensorModule.set_weights` roundtrips, RFC-6962 proofs, and exact integer Yuma consensus offline).
- **`live_testnet_netuid_registered`**: **`false`** (on-chain Bittensor Testnet NetUID registration awaits free `testTAO` via `tools/verisubnet_testnet_onchain.py --execute-btcli`).
- **`live_mainnet_tao_claimed`**: **`false`** (`0` mainnet TAO claims).
- **`onchain_extrinsics_broadcast`**: **`false`** (`0` extrinsics broadcast during benchmark or CI execution).
- **`fabricated_tx_hashes`**: **`0`** (`0` synthetic transaction or block hashes).
- **`paid_gpu_usd`**: **`0.00`** (`0` GPU runtime required).

---

## 2. 64-Miner x 100-Tempo (`6,400` Weight Events) Simultaneous 5-Attack Stress Results

`tools/verisubnet_v26_adversarial_stress_bench.py` directly imports and cross-verifies against `tools/verisubnet_v25_crypto_scale.py` (bit-exact parity verified on SS58-42 identities, 6-layer quantized PoI, `O(1)` verifier, RFC-6962 proofs, CRv3 commit-reveal, fixed-point Yuma emissions, and the `30`-byte V2.5 SCALE pin `0x0700010010000001000200030010ffff5cf4b9e80000fa00000000000000` / `6d0dc308...`), scaling to **`64` miners (`46` honest + `6` adaptive Sybil relay attackers + `12` cartel beneficiaries) x `100` tempos = `6,400` weight events** with **`272`-byte SCALE** `set_weights` encoding (exercising 2-byte compact length encoding `mode=1`).

Committed report: [`benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json`](benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json) (`deterministic_core_sha256`: `fcd8049c4d535e5fa0abd140f0aa7e301b92f3c8534bb325c003f743f8bbf312`).

| Simultaneous Attack Vector | Adversarial Pressure (`100` Tempos) | Defense Mechanism | Measured Outcome |
| :--- | :--- | :--- | :--- |
| **1. `28%`-Stake Cartel Collusion** | `2` cartel validators (`28,000 / 100,000 TAO`) submit `200/200` valid CRv3 reveals targeting `18` attacker miners (`1,200` lazy-skip proofs) | `O(1)` PoI slash + strict `KAPPA_U16=32768` stake-weighted Yuma clipping (`36` cells clipped/tempo = `3,600` total) | **`0.000000 TAO` (`0` rao) cartel drain**, `0.0%` cartel trust, `11.480000 TAO` drain prevented |
| **2. Adaptive Sybil Relay Theft** | `6` Sybil miners x `100` tempos (`600` attempts: `204` direct relay, `198` mutated-`H_0` relay, `198` logits tamper) | Hotkey-bound `H_0`, per-layer `VS25_SALT`, full `H_0..H_6 || logits` Fiat-Shamir preimage check | **`600 / 600` (`100.0%`) blocked**, **`0` rao** Sybil emissions |
| **3. CRv3 Delayed / Mismatched Reveal** | `100` faulty reveals (`34` early `< commit+12`, `33` expired `> commit+112`, `33` tampered digest) | Strict block-window bounds + constant-time `BLAKE2b-256` reveal check (`600/600` honest verified) | **`100 / 100` (`100.0%`) rejected**, `0` corrupted weights in Yuma |
| **4. Weight-Copying Front-Run** | `100` attempts (`50` commit-hash replays under copier SS58 + `50` post-reveal same-tempo commits) | `validator_ss58` commit domain separation + CRv3 timelock; rotating scores induce `129,557 u16` mean `t-1` L1 divergence | **`100 / 100` (`100.0%`) blocked** |
| **5. `kappa = 0.50` Boundary Tie (`32767` vs `32768`)** | Exact `50.00%` stake split (`50,000` vs `50,000 TAO`) across `64` miners x `100` tempos (+ `4`-miner Finney parity check) | Strict `KAPPA_U16=32768` (`50.000763%`) clips `312` cells/tempo (`31,200` total), drops cartel trust `100% -> 0%`, triggers PoI-gated tie-break | `32767`: **`20.501242 TAO`** cartel drain (`0` clips) vs `32768`+PoI: **`0.000000 TAO`** drain, **`0`-rao drift** |

### Exact `100`-Tempo Integer Emission Conservation & Transparency Proofs

- **Total Pool (`100` Tempos)**: `100.000000 TAO` (`100,000,000,000 rao`) = `18.000000 TAO` owner + `41.000000 TAO` honest validators + `0.000000 TAO` cartel validators + `41.000000 TAO` honest miners (`100.00%` share) + **`0.000000 TAO` cartel miners**.
- **Conservation Drift**: **`0` rao** total (`max_abs_tempo_drift_rao = 0`).
- **SCALE & RFC-6962 Log**: `100 / 100` `272`-byte `SubtensorModule.set_weights` roundtrips verified; `100`-leaf RFC-6962 Merkle root `e52b9a09908c1fb121901e263e30247830834b2243183f732fe58607d0d58f2f` with verified inclusion proofs (`idx 0, 49, 99`) and append-only consistency proofs (`1 -> 50`, `50 -> 100`, `1 -> 100`).

---

## 3. Exact `O(1)` vs `O(L)` PoI Scaling Across `L = 6, 12, 24` Layers

Generalized quantized Transformer PoI matches sealed V2.5 bit-for-bit at `L = 6` and scales cleanly across `L = 6, 12, 24` (`10/10` honest accepted, `10/10` relay blocked, `10/10` lazy-skip blocked at every depth):

| Depth `L` | Miner / Verifier Layers | Exact MACs (Miner vs Verifier) | Exact Layer Work Ratio | Median CPU Miner (ms) | Median CPU Verifier (ms) | Measured Speedup |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`L = 6`** | `6` vs `1` | `32,768` vs `5,568` (`5.89x`) | **`6.00x`** | `11.7632 ms` (`1.000x`) | `2.2647 ms` (`1.000x`) | **`5.194x`** |
| **`L = 12`** | `12` vs `1` | `65,408` vs `5,568` (`11.75x`) | **`12.00x`** | `27.2507 ms` (`2.317x`) | `2.6142 ms` (`1.154x`) | **`10.424x`** |
| **`L = 24`** | `24` vs `1` | `130,688` vs `5,568` (`23.47x`) | **`24.00x`** | `37.8784 ms` (`3.220x`) | `1.9526 ms` (`0.862x`) | **`19.399x`** |

Verifier CPU latency stays `O(1)` (`2.265 ms -> 2.614 ms -> 1.953 ms`, measured via preemption-immune `time.process_time()` median) while miner forward scales linearly `O(L)` (`11.763 ms -> 27.251 ms -> 37.878 ms`). Verification CI gates fail closed strictly on exact deterministic cryptographic and `O(1)` vs `O(L)` algorithmic MAC invariants while reporting live timing as observational telemetry.

---

## 4. Strict OASIS SARIF 2.1.0 Exporter & Reusable GitHub Action (`action.yml`)

`tools/verisubnet_v26_sarif_exporter.py` converts `verisubnet-audit` JSON output, raw Opentensor Finney census snapshots, legacy V2.3 SARIF documents, V2.6 stress reports, or generic subnet findings JSON into strict GitHub Code Scanning **OASIS SARIF v2.1.0** (`ruleIndex`, numeric `security-severity`, `external/cwe/cwe-*` tags, 1-based physical regions, and 64-lowercase-hex `partialFingerprints.primaryLocationLineHash`), validated by `validate_sarif_v2_1_0` / `--validate-sarif`.

Committed Finney Block `#9,800,186` Code Scanning SARIF: [`benchmarks/verisubnet_v26_finney_code_scanning.sarif.json`](benchmarks/verisubnet_v26_finney_code_scanning.sarif.json) (`41` findings across `16` flagship subnets: `9` CRITICAL `VS-YUMA-001`, `6` HIGH `VS-YUMA-002`, `10` HIGH `VS-YUMA-003`, `16` MODERATE `VS-YUMA-004`; `15 error / 26 warning`).

### GitHub Actions Usage (`action.yml`)

The composite action in [`action.yml`](action.yml) binds every input strictly via `env:` (zero expression interpolation inside `run:` blocks, zero `eval`, strict bash arrays, and fail-closed path/allowlist validation):

```yaml
- name: Run VeriSubnet V2.6 Security & Stress Gate
  id: verisubnet
  uses: duongynhi000006-tech/verisubnet-bittensor-v1@main
  with:
    mode: "both"
    audit-input: "artifacts/live_opentensor_yuma_audit_snapshot.json"
    sarif-output: "verisubnet.sarif.json"
    stress-report-output: "verisubnet_stress_report.json"
    verify-committed-stress: "true"
    fail-on: "critical"

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.verisubnet.outputs.sarif-file }}
```

### SARIF 2.1.0 Rule Reference

#### VS-YUMA-001
- **UnilateralMajorityCartelRisk** (`CRITICAL`, `security-severity: 9.5`, `CWE-284`): Single validator controls `> 50%` of on-chain StakeWeight (`Nakamoto-50 == 1`).

#### VS-YUMA-002
- **DuopolyOrHighHHIConcentration** (`HIGH`, `security-severity: 8.2`, `CWE-284`): Duopoly stake control (`Nakamoto-50 == 2`) or high antitrust concentration (`HHI >= 2500 bps`).

#### VS-YUMA-003
- **Top3CoalitionSupermajorityExposure** (`HIGH`, `security-severity: 7.5`, `CWE-693`): Top-3 validators jointly control `>= 85.00%` of StakeWeight.

#### VS-YUMA-004
- **OnChainKappa50PctTieBoundaryGap** (`MODERATE`, `security-severity: 5.8`, `CWE-682`): Subnet runs `Kappa < 32768` (default `32767 = 49.999237%`), leaving exact `50.00%` ties unclipped.

#### VS-YUMA-005
- **WeightCopyingFrontRunExposure** (`HIGH`, `security-severity: 7.8`, `CWE-362`): Weight-copying front-run bypassed CRv3 domain separation or timelock window.

#### VS-YUMA-006
- **CartelEmissionDrainOrRaoDrift** (`CRITICAL`, `security-severity: 9.8`, `CWE-682`): Non-zero minority cartel emission drain or rao conservation drift detected.

#### VS-POI-001
- **SybilRelayOrUnverifiedInferenceLeak** (`CRITICAL`, `security-severity: 9.1`, `CWE-345`): Sybil relay theft, lazy layer skip, or tampered logits evaded `O(1)` PoI verification.

#### VS-CRV3-001
- **CommitRevealTimelockOrDigestFailure** (`HIGH`, `security-severity: 8.0`, `CWE-347`): Early, expired, or digest-mismatched CRv3 reveal bypassed verification.

---

## 5. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Re-execute and bit-exact verify the 64-miner x 100-tempo stress benchmark
python3 -O -B -W error tools/verisubnet_v26_adversarial_stress_bench.py \
  --verify-report benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json

# 3. Validate the committed GitHub Code Scanning OASIS SARIF 2.1.0 report
python3 -O -B -W error tools/verisubnet_v26_sarif_exporter.py \
  --validate-sarif benchmarks/verisubnet_v26_finney_code_scanning.sarif.json

# 4. Run full offline unit & adversarial test suite (12 tests, 0 skips)
python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v26_*.py" -v
```
