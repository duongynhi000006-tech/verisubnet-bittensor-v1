# VeriSubnet V2.2 -- Live Opentensor Subnet Yuma Cartel-Risk Audit Report

## 1. Live Chain Provenance & Honest Scope Disclosure

| Field | Verified On-Chain Value |
| :--- | :--- |
| Primary RPC Endpoint | `https://entrypoint-finney.opentensor.ai:443` (HTTPS :443 allowlisted, redirects disabled) |
| System Chain & Runtime | `Bittensor` / `node-subtensor` `specVersion=602` |
| Pinned Block Height | `#9,800,186` (`0x9589fa`) |
| Pinned Block Hash | `0xc4dedf0fe90244507f3e0156d1642da21bdcbd216608b58479e49395e89e3296` |
| Finalized Head Hash | `0x8811ce49afe5f20f42e1edc723929b469898bdf569fd2a11c1aa554c1c8d7f75` |
| `TotalNetworks` (`twox128`) | `144` (`0x658faa385070e074c85bf6b568cf05555f3bb7bcd0a076a48abf8c256d221721`) |
| dTAO `TaoWeight` (`u64`) | `3320413933267719290` (`18.00%`) |
| Audited Live Subnets | `16` flagship subnets (`963,039.5 TAO` pooled) |
| Risk Distribution | `CRITICAL=9` / `HIGH=6` / `MODERATE=1` / `LOW=0` |
| Snapshot SHA-256 | `0bfb52dd8dab22f5ddf255eca36dc98b6d995939c22c69b61852e587214f102f` |
| Honest Scope Flags | `read_only_rpc_audit=true`, `testnet_netuid_registered=false`, `live_mainnet_tao_claimed=false` |
| Testnet Cross-Check | `https://test.finney.opentensor.ai:443` block `#8,738,541` (`specVersion=602`, `TotalNetworks=784`) |

### Ecosystem-Wide Finney StakeWeight Census (`SN1..SN128`)

- Active subnets with non-zero on-chain `StakeWeight`: **`128`**
- Distribution: `Nakamoto-50=1: 83, Nakamoto-50=2: 44, Nakamoto-50=3: 1` (max observed `Nakamoto-50 = 3` on netuid `[61]`)

## 2. Live Subnet Cartel-Risk Leaderboard (Authoritative On-Chain `StakeWeight`)

| NetUID | Subnet | Risk | Score | Active Val | Nak-50 | Nak-33 | Gini | Top-1 | Top-3 | Pool (TAO) | Top-1 Clipped Drain (40T) |
| ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| SN3 | Teutonic | CRITICAL | 99 | 3 | 1 | 1 | 0.6658 | 99.90% | 100.00% | 63,003.1 | 16.400000 TAO (BREACH) |
| SN34 | Yugos | CRITICAL | 97 | 7 | 1 | 1 | 0.8181 | 91.17% | 98.46% | 33,296.4 | 16.400000 TAO (BREACH) |
| SN1 | Apex | CRITICAL | 89 | 11 | 1 | 1 | 0.8123 | 75.76% | 94.03% | 19,816.5 | 16.400000 TAO (BREACH) |
| SN18 | Zeus | CRITICAL | 86 | 6 | 1 | 1 | 0.6777 | 74.42% | 93.45% | 8,113.1 | 16.400000 TAO (BREACH) |
| SN5 | Hone | CRITICAL | 86 | 9 | 1 | 1 | 0.7382 | 73.89% | 90.44% | 32,801.4 | 16.400000 TAO (BREACH) |
| SN51 | lium.io | CRITICAL | 83 | 11 | 1 | 1 | 0.7623 | 68.00% | 87.46% | 186,675.2 | 16.400000 TAO (BREACH) |
| SN21 | AdTAO | CRITICAL | 79 | 53 | 1 | 1 | 0.9327 | 53.24% | 89.64% | 5,925.8 | 16.400000 TAO (BREACH) |
| SN4 | Targon | CRITICAL | 76 | 15 | 1 | 1 | 0.8002 | 50.51% | 89.47% | 128,430.3 | 16.400000 TAO (BREACH) |
| SN13 | Data Universe | CRITICAL | 70 | 8 | 1 | 1 | 0.5566 | 53.93% | 77.11% | 15,326.1 | 16.400000 TAO (BREACH) |
| SN8 | Vanta | HIGH | 66 | 14 | 2 | 1 | 0.7638 | 45.97% | 86.80% | 95,105.2 | 0.000000 TAO (DEFENDED) |
| SN9 | iota | HIGH | 65 | 13 | 2 | 1 | 0.7515 | 45.12% | 87.26% | 54,343.7 | 0.000000 TAO (DEFENDED) |
| SN19 | blockmachine | HIGH | 62 | 14 | 2 | 1 | 0.7271 | 44.57% | 77.76% | 27,405.8 | 0.000000 TAO (DEFENDED) |
| SN56 | Gradients | HIGH | 58 | 14 | 2 | 1 | 0.6926 | 40.18% | 73.60% | 47,028.0 | 0.000000 TAO (DEFENDED) |
| SN64 | Chutes | HIGH | 55 | 20 | 2 | 2 | 0.7781 | 27.99% | 77.86% | 181,049.2 | 0.000000 TAO (DEFENDED) |
| SN44 | Autonomy | HIGH | 50 | 14 | 2 | 2 | 0.6485 | 27.26% | 68.59% | 55,893.6 | 0.000000 TAO (DEFENDED) |
| SN61 | RedTeam | MODERATE | 41 | 10 | 3 | 2 | 0.5067 | 26.50% | 64.72% | 8,826.0 | 0.000000 TAO (DEFENDED) |

## 3. Exact 0-Rao-Drift Yuma Cartel-Drain Boundary Analysis (`40` Tempos x `1.000000000 TAO`)

Subtensor Finney `specVersion=602` configures `Kappa = 32767` (`0x7fff` = `49.999237%` of `65535`). At an exact `50.00%` stake split, `32767` leaves cartel validator trust unpenalized (`100.00%`, `0` clipped cells), whereas VeriSubnet strict `KAPPA_U16 = 32768` (`0x8000` = `50.000763%`) detects the tie and zeroes validator trust (`0.00%`, `8` clipped cells):

| Cartel Share | Unclipped Drain (TAO) | On-Chain `Kappa=32767` Drain / Trust | VeriSubnet `Kappa=32768` Drain / Trust | Rao Drift |
| ---: | ---: | :--- | :--- | ---: |
| 28% | 4.592000 | 0.000000 TAO / 0.0% trust | 0.000000 TAO / 0.0% trust | 0 |
| 49% | 8.036000 | 0.000000 TAO / 0.0% trust | 0.000000 TAO / 0.0% trust | 0 |
| 50% | 8.200000 | 8.200000 TAO / 100.0% trust | 8.200000 TAO / 0.0% trust | 0 |
| 51% | 8.364000 | 16.400000 TAO / 100.0% trust | 16.400000 TAO / 100.0% trust | 0 |

## 4. Security Architecture Note

- **Why Both Neural PoI + Live StakeWeight Auditing Are Required**: When a subnet has `Nakamoto-50 = 1` (single validator > 50% `StakeWeight`), Yuma `kappa`-clipping alone cannot stop a unilateral majority cartel. Combining VeriSubnet's cryptographic `O(1)` Fiat-Shamir Neural Proof-of-Inference (detecting dishonest/relay/lazy miners independently of validator stake) with continuous live `StakeWeight` decentralization monitoring and strict `KAPPA_U16 = 32768` provides defense-in-depth for both Track 1 subnets and Track 2 ecosystem tooling.
