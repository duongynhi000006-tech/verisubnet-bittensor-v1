#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# VeriSubnet V2 -- 1-Command Bittensor Testnet Subnet Deployment Playbook
#
# Prerequisites:
#   1. Python 3.10+ with `pip install -e ".[bittensor]"` (installs `btcli` and `bittensor>=8.0.0`).
#   2. Claim free testTAO from the official Bittensor Discord faucet (`#testnet-faucet`)
#      for your newly created coldkey SS58 address before running `btcli subnet create`.

set -euo pipefail

NETWORK="${NETWORK:-test}"
WALLET_NAME="${WALLET_NAME:-verisubnet_owner}"
HOTKEY_MINER="${HOTKEY_MINER:-miner_0}"
HOTKEY_VALIDATOR="${HOTKEY_VALIDATOR:-validator_0}"
NETUID="${NETUID:-}"
AXON_PORT="${AXON_PORT:-8091}"

echo "=== [1/5] Verifying Live Bittensor Testnet Substrate RPC ==="
python3 -m verisubnet.cli --probe-testnet --out /tmp/verisubnet_testnet_probe.json

if ! command -v btcli >/dev/null 2>&1; then
  echo "ERROR: btcli not found. Install Bittensor SDK first:" >&2
  echo "  pip install -e '.[bittensor]'" >&2
  exit 2
fi

echo "=== [2/5] Creating Coldkey & Neuron Hotkeys (if absent) ==="
btcli wallet new_coldkey --wallet.name "${WALLET_NAME}" --no_password || true
btcli wallet new_hotkey --wallet.name "${WALLET_NAME}" --wallet.hotkey "${HOTKEY_MINER}" --no_password || true
btcli wallet new_hotkey --wallet.name "${WALLET_NAME}" --wallet.hotkey "${HOTKEY_VALIDATOR}" --no_password || true

echo "=== [3/5] Checking Testnet Balance (Claim Free testTAO via Bittensor Discord Faucet) ==="
btcli wallet balance --wallet.name "${WALLET_NAME}" --network "${NETWORK}"

if [[ -z "${NETUID}" ]]; then
  echo "=== [4/5] Creating New Subnet on Bittensor Testnet (${NETWORK}) ==="
  echo "Run: btcli subnet create --wallet.name ${WALLET_NAME} --network ${NETWORK}"
  echo "Then re-run this script with NETUID=<assigned_netuid> to register miner & validator."
  exit 0
fi

echo "=== [4/5] Registering Miner & Validator Hotkeys on NetUID ${NETUID} (${NETWORK}) ==="
btcli subnet register --netuid "${NETUID}" --wallet.name "${WALLET_NAME}" --wallet.hotkey "${HOTKEY_MINER}" --network "${NETWORK}"
btcli subnet register --netuid "${NETUID}" --wallet.name "${WALLET_NAME}" --wallet.hotkey "${HOTKEY_VALIDATOR}" --network "${NETWORK}"

echo "=== [5/5] Launching VeriSubnet V2 Miner Axon & Validator Dendrite ==="
echo "Start Miner    : python3 -m neurons.miner --port ${AXON_PORT} --seed ${HOTKEY_MINER}"
echo "Start Validator: python3 -m neurons.validator --netuid ${NETUID} --network ${NETWORK} --axon-urls http://127.0.0.1:${AXON_PORT}"
