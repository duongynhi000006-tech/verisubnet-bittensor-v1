#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# VeriSubnet V2.1 -- 1-Command Fail-Closed Bittensor Testnet NetUID Registration Kit
#
# Usage:
#   bash register_testnet_netuid.sh --dry-run [--offline]
#   bash register_testnet_netuid.sh --create-subnet --coldkey <SS58> --miner-hotkey <SS58> --validator-hotkey <SS58> --balance-tao <TAO>
#   bash register_testnet_netuid.sh --register-netuid <NETUID> --wallet <NAME> --miner-name <HK> --validator-name <HK>
#
# Notes:
#   - Default mode is safe `--dry-run` (zero on-chain writes, zero secret logging).
#   - Claim free testTAO from the official Bittensor Discord faucet (#testnet-faucet)
#     before executing `--create-subnet` or `--register-netuid`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="dry-run"
OFFLINE=0
NETWORK="${NETWORK:-test}"
WALLET_NAME="${WALLET_NAME:-verisubnet_owner}"
MINER_NAME="${MINER_NAME:-miner_0}"
VALIDATOR_NAME="${VALIDATOR_NAME:-validator_0}"
AXON_PORT="${AXON_PORT:-8091}"
MIN_BURN_TAO="${MIN_BURN_TAO:-100.0}"
COLDKEY_SS58="${COLDKEY_SS58:-}"
MINER_SS58="${MINER_SS58:-}"
VALIDATOR_SS58="${VALIDATOR_SS58:-}"
BALANCE_TAO="${BALANCE_TAO:-0.0}"
NETUID="${NETUID:-0}"
RECEIPT_OUT="${RECEIPT_OUT:-/tmp/verisubnet_testnet_netuid_receipt.json}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --offline) OFFLINE=1; shift ;;
    --create-subnet) MODE="create-subnet"; shift ;;
    --register-netuid) MODE="register-netuid"; NETUID="${2:-0}"; shift 2 ;;
    --network) NETWORK="${2:-test}"; shift 2 ;;
    --wallet) WALLET_NAME="${2:-verisubnet_owner}"; shift 2 ;;
    --miner-name) MINER_NAME="${2:-miner_0}"; shift 2 ;;
    --validator-name) VALIDATOR_NAME="${2:-validator_0}"; shift 2 ;;
    --coldkey) COLDKEY_SS58="${2:-}"; shift 2 ;;
    --miner-hotkey) MINER_SS58="${2:-}"; shift 2 ;;
    --validator-hotkey) VALIDATOR_SS58="${2:-}"; shift 2 ;;
    --balance-tao) BALANCE_TAO="${2:-0.0}"; shift 2 ;;
    --min-burn-tao) MIN_BURN_TAO="${2:-100.0}"; shift 2 ;;
    --out-receipt) RECEIPT_OUT="${2:-/tmp/verisubnet_testnet_netuid_receipt.json}"; shift 2 ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

echo "=== [1/4] Verifying Pinned Opentensor Testnet RPC Baseline ==="
python3 -O -B -W error "${SCRIPT_DIR}/testnet_preflight_verifier.py" \
  --verify-offline-snapshot "${SCRIPT_DIR}/artifacts/v2_pinned_manifest.json"

if [[ "${OFFLINE}" -eq 0 ]]; then
  echo "=== [2/4] Running Live Read-Only Opentensor Testnet HTTPS Probe ==="
  python3 -O -B -W error "${SCRIPT_DIR}/testnet_preflight_verifier.py" --probe-live-testnet
else
  echo "=== [2/4] Offline Airgapped Mode Active (Skipping Live Network Probe) ==="
fi

if [[ "${MODE}" == "dry-run" ]]; then
  echo "=== [3/4] Checking Local btcli Availability ==="
  if command -v btcli >/dev/null 2>&1; then
    echo "BTCLI_AVAILABLE: yes ($(command -v btcli))"
  else
    echo "BTCLI_AVAILABLE: no (install via: pip install bittensor>=8.0.0)"
  fi
  echo "=== [4/4] Dry-Run Preflight Complete (Zero On-Chain Mutations) ==="
  echo "Next Steps Once Free Discord #testnet-faucet testTAO Is Claimed:"
  echo "  1. btcli wallet new_coldkey --wallet.name ${WALLET_NAME}"
  echo "  2. btcli wallet new_hotkey  --wallet.name ${WALLET_NAME} --wallet.hotkey ${MINER_NAME}"
  echo "  3. btcli wallet new_hotkey  --wallet.name ${WALLET_NAME} --wallet.hotkey ${VALIDATOR_NAME}"
  echo "  4. bash register_testnet_netuid.sh --create-subnet --coldkey <SS58> --miner-hotkey <SS58> --validator-hotkey <SS58> --balance-tao <TAO>"
  echo "  5. bash register_testnet_netuid.sh --register-netuid <NETUID> --wallet ${WALLET_NAME}"
  exit 0
fi

echo "=== [3/4] Enforcing Fail-Closed SS58 Identity & testTAO Balance Gate ==="
if ! command -v btcli >/dev/null 2>&1; then
  echo "ERROR: btcli is required for live registration. Install: pip install bittensor>=8.0.0" >&2
  exit 2
fi

if [[ "${MODE}" == "create-subnet" ]]; then
  python3 -O -B -W error "${SCRIPT_DIR}/testnet_preflight_verifier.py" \
    --check-wallet \
    --coldkey "${COLDKEY_SS58}" \
    --miner-hotkey "${MINER_SS58}" \
    --validator-hotkey "${VALIDATOR_SS58}" \
    --balance-tao "${BALANCE_TAO}" \
    --min-burn-tao "${MIN_BURN_TAO}"
  echo "=== [4/4] Creating VeriSubnet V2.1 Subnet on Bittensor Testnet (${NETWORK}) ==="
  btcli subnet create --wallet.name "${WALLET_NAME}" --network "${NETWORK}"
  exit 0
fi

if [[ "${MODE}" == "register-netuid" ]]; then
  if [[ ! "${NETUID}" =~ ^[1-9][0-9]*$ ]]; then
    echo "ERROR: --register-netuid requires a positive integer NetUID (got '${NETUID}')" >&2
    exit 2
  fi
  echo "=== [4/4] Registering Miner & Validator Hotkeys on NetUID ${NETUID} (${NETWORK}) ==="
  btcli subnet register --netuid "${NETUID}" --wallet.name "${WALLET_NAME}" --wallet.hotkey "${MINER_NAME}" --network "${NETWORK}"
  btcli subnet register --netuid "${NETUID}" --wallet.name "${WALLET_NAME}" --wallet.hotkey "${VALIDATOR_NAME}" --network "${NETWORK}"
  echo "Registered NetUID ${NETUID}. Start neurons via:"
  echo "  python3 -m neurons.miner --port ${AXON_PORT} --seed ${MINER_NAME}"
  echo "  python3 -m neurons.validator --netuid ${NETUID} --network ${NETWORK} --axon-urls http://127.0.0.1:${AXON_PORT}"
  echo "Receipt target path: ${RECEIPT_OUT}"
  exit 0
fi

echo "ERROR: Invalid mode '${MODE}'" >&2
exit 2
