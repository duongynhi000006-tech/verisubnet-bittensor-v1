#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# VeriSubnet V2 -- 1-Command Local Multi-Process TCP Subnet Demo
# Spawns 4 live OS miner processes (2 honest + 1 live TCP relay thief + 1 tamper adversary),
# runs signed Dendrite TCP queries + O(1) quantized Transformer spot-checks + CRv3 + Yuma,
# and verifies every cryptographic receipt & Merkle proof end-to-end.

set -euo pipefail

OUT_DIR="${1:-/tmp/verisubnet_v2_local_demo}"
mkdir -p "${OUT_DIR}"

echo "=== [1/3] Running Multi-Process Localhost TCP E2E Subnet Benchmark ==="
python3 -B -m verisubnet.cli --run-e2e-tcp --out-report "${OUT_DIR}/verisubnet_v2_report.json"

echo "=== [2/3] Verifying Cryptographic Report & RFC-6962 Merkle Proofs (Fail-Closed) ==="
python3 -B -m verisubnet.cli --verify-report "${OUT_DIR}/verisubnet_v2_report.json"

echo "=== [3/3] Rendering Strict-CSP Offline Interactive Explorer ==="
python3 -B -m verisubnet.cli --render-explorer --report "${OUT_DIR}/verisubnet_v2_report.json" --out-html "${OUT_DIR}/verisubnet_v2_explorer.html"

echo "DONE: Artifacts written to ${OUT_DIR}"
