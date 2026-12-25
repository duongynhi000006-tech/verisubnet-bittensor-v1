# VeriSubnet V2.4 -- Pure-Stdlib Bittensor Testnet SCALE Verifier & Zero-Secret Registration Wrapper

- **Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` Pool)
- **Public Repository**: `https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1`
- **Tool**: [`tools/verisubnet_testnet_onchain.py`](tools/verisubnet_testnet_onchain.py) (`v2.4.0`, **`0` third-party PyPI dependencies**, pure Python 3.10+ stdlib)
- **Author**: Nguyen Quang Huy | **License**: [MIT](LICENSE)

---

## 1. Honest Testnet Scope Disclosure

- **`live_testnet_netuid_registered`**: **`false`** (on-chain NetUID creation awaits free `testTAO` from the official Bittensor Discord `#testnet-faucet` onto our Testnet `sr25519` coldkey).
- **`onchain_extrinsics_broadcast`**: **`false`** (no extrinsics broadcast during staging or offline testing).
- **`fabricated_tx_hashes_present`**: **`false`** (`0` synthetic block hashes or transaction hashes).
- Offline `--offline-rpc-fixture` verification strictly keeps `live_testnet_netuid_registered = false`; only a live HTTPS JSON-RPC proof confirming both `SubtensorModule.NetworksAdded(netuid) == true` and `SubtensorModule.SubnetOwner(netuid) == expected_owner` sets `live_testnet_netuid_registered = true`.

---

## 2. Verified Bittensor Testnet Substrate SCALE Layouts (`specVersion 602`)

Every storage key encoder and SCALE decoder in `tools/verisubnet_testnet_onchain.py` is implemented in pure Python 3.10+ stdlib and verified against live Bittensor Testnet (`https://test.finney.opentensor.ai:443`):

| Storage Item | Storage Key Formula | SCALE Value Layout |
| :--- | :--- | :--- |
| `System.Account` | `Twox128("System") + Twox128("Account") + Blake2b128Concat(AccountId32)` | `56` bytes (`4*u32 + 3*u64 + u128` Bittensor Subtensor `Balance=u64`, with `80`-byte Substrate `Balance=u128` fallback; `None` -> `0` rao) |
| `SubtensorModule.TotalNetworks` | `Twox128("SubtensorModule") + Twox128("TotalNetworks")` | `u16` little-endian |
| `SubtensorModule.NetworksAdded` | `Twox128("SubtensorModule") + Twox128("NetworksAdded") + Identity(u16_LE)` | SCALE `bool` (`0x01` / `0x00`) |
| `SubtensorModule.SubnetOwner` | `Twox128("SubtensorModule") + Twox128("SubnetOwner") + Identity(u16_LE)` | `32`-byte `AccountId32` -> SS58 prefix-42 (`BLAKE2b-512("SS58PRE"+payload)[:2]`) |
| `SubtensorModule.CommitRevealWeightsEnabled` | `Twox128("SubtensorModule") + Twox128("CommitRevealWeightsEnabled") + Identity(u16_LE)` | SCALE `bool` (`0x01` / `0x00` / `None`) |
| `SubtensorModule.NetworkLastLockCost` / `NetworkMinLockCost` | `Twox128("SubtensorModule") + Twox128("<Item>")` | `u64` little-endian (rao, `1 TAO = 1e9 rao`) |
| `SubtensorModule.Burn` | `Twox128("SubtensorModule") + Twox128("Burn") + Identity(u16_LE)` | `u64` little-endian (rao) |

---

## 3. Fail-Closed Security Architecture

- **Zero-Secret Credential Handling (`rc=2`)**:
  - Strictly rejects `--mnemonic`, `--seed`, `--secret`, `--privkey`, or 12/24-word phrases on CLI `argv` with zero echo.
  - Reads `BITTENSOR_TESTNET_MNEMONIC` ONLY from process environment or an explicit `--env-file <path>` verified as a regular non-symlink file with strict `0600`/`0400` permissions (`mode & 0o077 == 0`).
  - Scans all serialized stdout and written JSON receipts to guarantee zero secret leakage.
- **SSRF-Hardened HTTPS JSON-RPC (`rc=2`)**:
  - Enforces `https://` only, disables HTTP redirects, blocks embedded URL credentials, and rejects loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC1918 private IPs, link-local / cloud metadata (`169.254.169.254`), and non-public DNS resolutions.
- **Fail-Closed Operational Holds & Pre-Exec Wallet Binding (`rc=2` / `rc=3`)**:
  - `--execute-btcli` is blocked unless `--dry-run` is absent, RPC is live HTTPS (never offline fixture), live on-chain `free_rao >= required_subnet_lock_cost_rao`, valid `BITTENSOR_TESTNET_MNEMONIC` authorization gate passes (`0600` env file or process env), local `<wallet_path>/<wallet_name>/coldkey` exists as a regular non-symlink `0600`/`0400` file (missing -> `rc=3`, permissive/symlink -> `rc=2`), `<wallet_path>/<wallet_name>/coldkeypub.txt` `ss58Address` matches `--address` constant-time (mismatch -> `rc=2`), and `btcli` is installed on `PATH` (signs strictly via verified local `0600` coldkey; `0` secrets passed on CLI argv or child env).
  - Rejects non-finite (`NaN`/`Inf`) or negative `--min-burn-tao` values fail-closed (`rc=2`).
- **Filesystem Guards (`rc=2`)**:
  - Rejects restricted credential-like tokens in both output filenames AND directory components, rejects `..` traversal, pre-resolve symlinks (leaf and ancestors), duplicate CLI flags, duplicate JSON keys, `NaN`/`Inf` JSON, read-only targets, and immutable stage directories.

---

## 4. Usage & Clean-Room Verification

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Check live Bittensor Testnet balance & current subnet lock cost (read-only HTTPS RPC)
python3 -O -B -W error tools/verisubnet_testnet_onchain.py \
  --check-balance \
  --address <YOUR_SS58_PREFIX42_ADDRESS>

# 3. Preview dry-run registration plan (default safe mode; 0 extrinsics broadcast)
python3 -O -B -W error tools/verisubnet_testnet_onchain.py \
  --dry-run \
  --address <YOUR_SS58_PREFIX42_ADDRESS>

# 4. Execute live registration ONLY after testTAO balance >= lock cost (verified local 0600 wallet + 0600 env file)
python3 -O -B -W error tools/verisubnet_testnet_onchain.py \
  --execute-btcli \
  --address <YOUR_SS58_PREFIX42_ADDRESS> \
  --wallet-path ~/.bittensor/wallets \
  --wallet-name verisubnet_testnet \
  --env-file /path/to/chmod_0600_testnet_env

# 5. Verify on-chain netuid ownership & Commit-Reveal v3 state and emit signed receipt
python3 -O -B -W error tools/verisubnet_testnet_onchain.py \
  --verify-netuid <NETUID> \
  --owner <YOUR_SS58_PREFIX42_ADDRESS> \
  --out-json /tmp/testnet_onchain_verification_receipt.json

# 6. Run full offline clean-room test suite (0 network calls, 0 third-party deps, 0 skips)
python3 -O -B -W error -m unittest discover -s tests -p "test_testnet_onchain_*.py" -v
```
