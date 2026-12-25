# verisubnet-audit (`v2.3.0`)

Zero-dependency pure Python 3.10+ CLI package for offline Bittensor Subtensor Yuma Consensus
cartel-risk auditing (`Nakamoto-50`, `HHI`, `Gini`, Top-1/Top-3 stake shares, `Kappa=32767 vs 32768`
boundary divergence), OASIS SARIF v2.1.0 CI gating, and deterministic Bittensor Testnet CRv3/PoI
pre-flight verification.

## Quickstart (Zero Third-Party Dependencies)

```bash
# Run directly without installing:
PYTHONPATH=. python3 -m verisubnet_audit --snapshot ../../artifacts/live_opentensor_yuma_audit_snapshot.json

# Or install offline into any Python 3.10+ environment:
pip install --no-deps --no-build-isolation .
verisubnet-audit --snapshot ../../artifacts/live_opentensor_yuma_audit_snapshot.json --out-sarif /tmp/yuma.sarif.json
verisubnet-audit --testnet-dry-run --testnet-receipt ../../artifacts/testnet_rpc_receipt.json
```

License: [MIT](LICENSE).
