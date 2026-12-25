# VeriSubnet V2.3 -- Zero-Dependency `verisubnet-audit` Subtensor CLI & SARIF 2.1.0 CI Gate

- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` Pool)
- **Public Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
- **Package**: [`packages/verisubnet-audit/`](packages/verisubnet-audit/pyproject.toml) (`verisubnet-audit v2.3.0`, **`0` third-party PyPI dependencies**, pure Python 3.10+ stdlib)
- **Author**: Nguyen Quang Huy | **License**: [MIT](LICENSE)

---

## 1. Honest Testnet & Live Census Scope Disclosure

- **`live_finney_census_block`**: **`#9,800,186`** (`0xc4dedf0fe90244507f3e0156d1642da21bdcbd216608b58479e49395e89e3296`, read-only HTTPS JSON-RPC snapshot pinned at [`artifacts/live_opentensor_yuma_audit_snapshot.json`](artifacts/live_opentensor_yuma_audit_snapshot.json), SHA-256 `0bfb52dd8dab22f5...`)
- **`pinned_testnet_rpc_block`**: **`#8,737,217`** (`specVersion=602`, `ss58Format=42`, `total_networks_u16=782`, [`artifacts/testnet_rpc_receipt.json`](artifacts/testnet_rpc_receipt.json), SHA-256 `590b4a73223b9b10...`)
- **`live_testnet_netuid_registered`**: **`false`**
- **`live_mainnet_tao_claimed`**: **`false`**
- **`fabricated_tx_hashes_present`**: **`false`**
- `--testnet-dry-run` performs pure-stdlib SS58 prefix-42 BLAKE2b checksum verification, deterministic Commit-Reveal v3 (`CRv3`) timelock commit/reveal/tamper checks, and quantized Neural PoI verification offline without broadcasting extrinsics. Live Testnet NetUID registration awaits free `testTAO` from the official Bittensor Discord `#testnet-faucet`.

---

## 2. What `verisubnet-audit v2.3.0` Delivers

1. **Offline Airgap Subtensor Snapshot Auditor (`--snapshot`)**:
   - Independently recomputes exact zero-float-drift integer metrics directly from Finney on-chain `StakeWeight` vectors:
     - **`Nakamoto-50`**, **`Nakamoto-33`**, **`Nakamoto-Kappa`**
     - **Exact Herfindahl-Hirschman Index (`HHI`)** on standard `0..10,000` bps antitrust scale (`hhi_bps`) and `hhi_e6`
     - **Exact Stake Gini (`gini_e6`)** verified `1:1` against VeriSubnet V2.2 (`16/16` flagship subnets)
     - **Top-1 / Top-2 / Top-3 / Top-5 stake shares**
     - **Exact `0`-rao-drift Yuma `Kappa=32767 vs 32768` boundary sensitivity**: confirms that at a `50.00%` stake split, on-chain `Kappa=32767` leaves cartel validator trust at `100.0%` (`0` clipped cells), whereas strict `KAPPA_U16=32768` zeroes trust (`0.0%`, `8` clipped cells) with `0` rao drift.
   - **Verified Finney Block `#9,800,186` Census Results**:
     - `128` active subnets (`SN1..SN128`): **`83/128 (64.8%)`** `Nakamoto-50 = 1`, **`44/128 (34.4%)`** `Nakamoto-50 = 2`, only **`1/128` (`SN61`)** `Nakamoto-50 = 3`.
     - `16` flagship subnets pooling **`963,039.5 TAO`** (`963,039,473,146,519` rao): `CRITICAL=9`, `HIGH=6`, `MODERATE=1`, `LOW=0`.
2. **Deterministic JSON, OASIS SARIF v2.1.0 CI Gate & Markdown Exporters**:
   - Emits GitHub Code Scanning-compatible **OASIS SARIF v2.1.0** (`VS-YUMA-001..004`) with `--fail-on <none|moderate|high|critical>` (`rc=1` gate enforcement).
3. **Deterministic Bittensor Testnet CRv3/PoI Pre-Flight Harness (`--testnet-dry-run`)**:
   - Validates pinned Testnet RPC receipt, verifies SS58 prefix-42 BLAKE2b checksums (rejecting corrupted addresses), proves CRv3 timelock commitment/tamper rejection and Neural PoI verification, and prints the exact 1-command `btcli` launch sequence.
4. **Hardened Fail-Closed CLI Security (`rc=2`)**:
   - Enforces duplicate-flag rejection, strict JSON (`0` duplicate keys, `0` `NaN`/`Inf`), traversal `..` blocking, **pre-resolve symlink rejection** (leaf & every ancestor), sensitive output filename token blocking, and immutable stage write protection.

---

## 3. Installation & Clean-Room Verification

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run offline Finney Block #9,800,186 audit & emit JSON + SARIF 2.1.0 + Markdown (0 pip install required)
PYTHONPATH=packages/verisubnet-audit python3 -O -B -W error -m verisubnet_audit \
  --snapshot artifacts/live_opentensor_yuma_audit_snapshot.json \
  --strict-pins \
  --out-json /tmp/verisubnet_audit.json \
  --out-sarif /tmp/verisubnet_audit.sarif.json \
  --out-md /tmp/verisubnet_audit.md

# 3. Run deterministic Testnet CRv3 / PoI pre-flight dry-run
PYTHONPATH=packages/verisubnet-audit python3 -O -B -W error -m verisubnet_audit \
  --testnet-dry-run \
  --testnet-receipt artifacts/testnet_rpc_receipt.json \
  --strict-pins

# 4. Run full offline clean-room test suite (0 third-party deps, 0 skips)
python3 -O -B -W error -m unittest discover -s tests -p "test_*.py" -v

# 5. Optional standard PEP 517/621 offline install (0 external build-time or runtime PyPI deps)
pip install --no-deps --no-build-isolation packages/verisubnet-audit
verisubnet-audit --version
```
