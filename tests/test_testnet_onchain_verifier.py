#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""VeriSubnet V2.4 -- Offline Airgapped Verification Suite for Bittensor Testnet On-Chain Verifier."""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
STAGE_ROOT = TESTS_DIR.parent
TOOLS_DIR = STAGE_ROOT / "tools"
CLI_SCRIPT = TOOLS_DIR / "verisubnet_testnet_onchain.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import verisubnet_testnet_onchain as mod  # noqa: E402

PINNED_MIT_LICENSE_SHA256 = "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2"

# Real SS58 prefix-42 addresses (public, non-secret)
TESTNET_COLDKEY_SS58 = "5FWx5V3oGXebW1MApcFrZm1h2cT2YU49iqmMTr4iWeEq9XQk"
ALICE_SS58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
ALICE_PUBKEY_HEX = "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d"

# Real Bittensor Testnet Block #8,739,684 (specVersion=602) 56-byte System.Account SCALE payload
REAL_TESTNET_56B_ACCOUNT_HEX = (
    "0x69100000010000000100000000000000"
    "1988e60e00000000"
    "4acb890600000000"
    "0000000000000000"
    "00000000000000000000000000000080"
)

EXPECTED_STAGE_FILES = sorted(
    [
        "LICENSE",
        "README_TESTNET_ONCHAIN.md",
        "tests/test_testnet_onchain_verifier.py",
        "tools/verisubnet_testnet_onchain.py",
    ]
)


def _run_cli(args: list[str], extra_env: Dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("BITTENSOR_TESTNET_MNEMONIC", None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-O", "-B", "-W", "error", str(CLI_SCRIPT)] + list(args),
        capture_output=True,
        text=True,
        encoding="ascii",
        env=env,
        timeout=30,
        check=False,
    )


def _build_testnet_fixture() -> Dict[str, Any]:
    owner_pub = mod.decode_ss58_prefix42(TESTNET_COLDKEY_SS58)
    funded_56b = (
        struct.pack("<IIII", 7, 1, 1, 0)
        + struct.pack("<QQQ", 2_500_000_000, 0, 0)
        + (1 << 127).to_bytes(16, "little")
    )
    return {
        "chain_getHeader": {"number": "0x855b64"},
        "chain_getBlockHash": "0x9d2dddac4dca7c13e1a8034d3079b8c5a04940e86094a96d4ba2844996f08723",
        "state_getRuntimeVersion": {"specName": "node-subtensor", "specVersion": 602},
        "storage": {
            mod.storage_key_total_networks(): "0x1103",  # 785
            mod.storage_key_network_last_lock_cost(): "0x00ca9a3b00000000",  # 1.0 TAO
            mod.storage_key_network_min_lock_cost(): "0x00ca9a3b00000000",  # 1.0 TAO
            mod.storage_key_system_account(TESTNET_COLDKEY_SS58): None,  # 0.0 TAO awaiting faucet
            mod.storage_key_system_account(ALICE_SS58): "0x" + funded_56b.hex(),  # 2.5 TAO
            # Registered subnet 42 owned by TESTNET_COLDKEY_SS58 with CRv3 enabled
            mod.storage_key_networks_added(42): "0x01",
            mod.storage_key_subnet_owner(42): "0x" + owner_pub.hex(),
            mod.storage_key_commit_reveal_weights_enabled(42): "0x01",
            mod.storage_key_burn(42): "0x20a1070000000000",  # 0.0005 TAO
            # Subnet 1 owned by Alice with CRv3 unset
            mod.storage_key_networks_added(1): "0x01",
            mod.storage_key_subnet_owner(1): "0x" + ALICE_PUBKEY_HEX,
            mod.storage_key_commit_reveal_weights_enabled(1): None,
            mod.storage_key_burn(1): "0x00ca9a3b00000000",
        },
    }


class TestVeriSubnetTestnetOnchain(unittest.TestCase):
    def test_01_substrate_scale_keys_ss58_and_56b_80b_account_decoding(self) -> None:
        # Verify exact Substrate storage prefixes against live Bittensor Testnet specVersion=602
        self.assertTrue(
            mod.storage_key_system_account(ALICE_SS58).startswith(
                "0x26aa394eea5630e07c48ae0c9558cef7b99d880ec681799c0cf30e8886371da9"
            )
        )
        self.assertEqual(
            mod.storage_key_subnet_owner(1),
            "0x658faa385070e074c85bf6b568cf055536e3e82152c8758267395fe524fbbd160100",
        )
        self.assertEqual(
            mod.storage_key_commit_reveal_weights_enabled(256),
            "0x658faa385070e074c85bf6b568cf05558fb0d3eb3d4ea01122652b09d1d43c650001",
        )
        self.assertEqual(
            mod.storage_key_networks_added(1),
            "0x658faa385070e074c85bf6b568cf05550e30450fc4d507a846032a7fa65d9a430100",
        )

        # Verify SS58 prefix-42 round-trip & corrupt checksum rejection
        alice_pk = mod.decode_ss58_prefix42(ALICE_SS58)
        self.assertEqual(alice_pk.hex(), ALICE_PUBKEY_HEX)
        self.assertEqual(mod.encode_ss58_prefix42(alice_pk), ALICE_SS58)
        our_pk = mod.decode_ss58_prefix42(TESTNET_COLDKEY_SS58)
        self.assertEqual(len(our_pk), 32)
        self.assertEqual(mod.encode_ss58_prefix42(our_pk), TESTNET_COLDKEY_SS58)
        bad_ch = "2" if TESTNET_COLDKEY_SS58[-1] != "2" else "3"
        with self.assertRaises(mod.VeriSubnetOnchainSecurityError):
            mod.decode_ss58_prefix42(TESTNET_COLDKEY_SS58[:-1] + bad_ch)

        # Decode real 56-byte Bittensor Subtensor Testnet System.Account payload
        dec56 = mod.decode_system_account(REAL_TESTNET_56B_ACCOUNT_HEX)
        self.assertTrue(dec56["exists_on_chain"])
        self.assertEqual(dec56["scale_layout"], "subtensor_u64_56b")
        self.assertEqual(dec56["nonce"], 4201)
        self.assertEqual(dec56["free_rao"], 249_989_145)
        self.assertEqual(dec56["free_tao_exact"], "0.249989145")
        self.assertEqual(dec56["reserved_rao"], 109_693_770)

        # Decode standard 80-byte Substrate u128-balance layout as fallback
        raw80 = (
            struct.pack("<IIII", 12, 0, 1, 0)
            + (3_125_000_000).to_bytes(16, "little")
            + (0).to_bytes(16, "little")
            + (0).to_bytes(16, "little")
            + (1 << 127).to_bytes(16, "little")
        )
        dec80 = mod.decode_system_account("0x" + raw80.hex())
        self.assertEqual(dec80["scale_layout"], "substrate_u128_80b")
        self.assertEqual(dec80["free_tao_exact"], "3.125000000")

        # Absent account decodes cleanly as 0 rao
        dec0 = mod.decode_system_account(None)
        self.assertFalse(dec0["exists_on_chain"])
        self.assertEqual(dec0["free_rao"], 0)
        self.assertEqual(dec0["free_tao_exact"], "0.000000000")

    def test_02_check_balance_zero_and_funded_offline_fixture(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vso_t2_") as td:
            fx_path = Path(td) / "testnet_fixture.json"
            fx_path.write_text(json.dumps(_build_testnet_fixture(), indent=2), encoding="ascii")
            out_zero = Path(td) / "bal_zero.json"

            p0 = _run_cli(
                [
                    "--check-balance",
                    "--address",
                    TESTNET_COLDKEY_SS58,
                    "--offline-rpc-fixture",
                    str(fx_path),
                    "--out-json",
                    str(out_zero),
                ]
            )
            self.assertEqual(p0.returncode, 0, p0.stderr)
            d0 = json.loads(out_zero.read_text(encoding="ascii"))
            self.assertTrue(d0["ok"])
            self.assertEqual(d0["chain_context"]["block_number"], 8_739_684)
            self.assertEqual(d0["chain_context"]["spec_version"], 602)
            self.assertEqual(d0["account"]["free_rao"], 0)
            self.assertEqual(d0["subtensor_network_state"]["total_networks_u16"], 785)
            self.assertFalse(d0["subtensor_network_state"]["balance_sufficient_for_subnet_create"])
            self.assertEqual(d0["subtensor_network_state"]["shortfall_tao_exact"], "1.000000000")
            self.assertFalse(d0["honest_testnet_scope_disclosure"]["live_testnet_netuid_registered"])

            p1 = _run_cli(
                [
                    "--check-balance",
                    "--address",
                    ALICE_SS58,
                    "--offline-rpc-fixture",
                    str(fx_path),
                ]
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            d1 = json.loads(p1.stdout)
            self.assertEqual(d1["account"]["free_rao"], 2_500_000_000)
            self.assertEqual(d1["account"]["free_tao_exact"], "2.500000000")
            self.assertTrue(d1["subtensor_network_state"]["balance_sufficient_for_subnet_create"])
            self.assertEqual(d1["subtensor_network_state"]["shortfall_rao"], 0)

    def test_03_verify_netuid_owner_match_mismatch_and_receipt_integrity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vso_t3_") as td:
            fx_path = Path(td) / "testnet_fixture.json"
            fx_path.write_text(json.dumps(_build_testnet_fixture(), indent=2), encoding="ascii")
            rec_path = Path(td) / "testnet_onchain_verification_receipt.json"

            pm = _run_cli(
                [
                    "--verify-netuid",
                    "42",
                    "--owner",
                    TESTNET_COLDKEY_SS58,
                    "--offline-rpc-fixture",
                    str(fx_path),
                    "--out-json",
                    str(rec_path),
                ]
            )
            self.assertEqual(pm.returncode, 0, pm.stderr)
            rec = json.loads(rec_path.read_text(encoding="ascii"))
            self.assertTrue(rec["onchain_state"]["networks_added"])
            self.assertTrue(rec["onchain_state"]["owner_matches_expected"])
            self.assertTrue(rec["onchain_state"]["commit_reveal_weights_enabled"])
            self.assertEqual(rec["onchain_state"]["neuron_burn_tao_exact"], "0.000500000")
            # Offline fixture MUST keep live_testnet_netuid_registered == False
            self.assertFalse(rec["honest_testnet_scope_disclosure"]["live_testnet_netuid_registered"])
            self.assertFalse(rec["honest_testnet_scope_disclosure"]["fabricated_tx_hashes_present"])

            # Verify cryptographic receipt_content_sha256 self-consistency
            got_dig = rec.pop("receipt_content_sha256")
            self.assertEqual(got_dig, mod._canonical_receipt_digest(rec))

            # Mismatched owner check on subnet 1
            p_bad = _run_cli(
                [
                    "--verify-netuid",
                    "1",
                    "--owner",
                    TESTNET_COLDKEY_SS58,
                    "--offline-rpc-fixture",
                    str(fx_path),
                ]
            )
            self.assertEqual(p_bad.returncode, 0, p_bad.stderr)
            d_bad = json.loads(p_bad.stdout)
            self.assertEqual(d_bad["onchain_state"]["onchain_owner_ss58"], ALICE_SS58)
            self.assertFalse(d_bad["onchain_state"]["owner_matches_expected"])
            self.assertFalse(d_bad["onchain_state"]["commit_reveal_weights_enabled"])

    def test_04_zero_secret_dry_run_execute_holds_0600_env_and_cli_argv_rejection(self) -> None:
        dummy_words = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima"
        with tempfile.TemporaryDirectory(prefix="vso_t4_") as td:
            fx_path = Path(td) / "testnet_fixture.json"
            fx_path.write_text(json.dumps(_build_testnet_fixture(), indent=2), encoding="ascii")

            # 1. Default --dry-run succeeds honestly with 0 secrets
            p_dry = _run_cli(
                [
                    "--dry-run",
                    "--address",
                    TESTNET_COLDKEY_SS58,
                    "--offline-rpc-fixture",
                    str(fx_path),
                ]
            )
            self.assertEqual(p_dry.returncode, 0, p_dry.stderr)
            dry_obj = json.loads(p_dry.stdout)
            self.assertEqual(dry_obj["decision"], "DRY_RUN_AWAITING_TESTNET_FAUCET_TAO")
            self.assertTrue(dry_obj["honest_testnet_scope_disclosure"]["dry_run_only"])
            self.assertFalse(dry_obj["honest_testnet_scope_disclosure"]["live_testnet_netuid_registered"])
            self.assertFalse(dry_obj["honest_testnet_scope_disclosure"]["onchain_extrinsics_broadcast"])
            self.assertFalse(dry_obj["honest_testnet_scope_disclosure"]["fabricated_tx_hashes_present"])

            # 2. --execute-btcli against offline fixture rejected fail-closed rc=2
            p_ex_fx = _run_cli(
                [
                    "--execute-btcli",
                    "--address",
                    TESTNET_COLDKEY_SS58,
                    "--offline-rpc-fixture",
                    str(fx_path),
                ]
            )
            self.assertEqual(p_ex_fx.returncode, 2)

            # 3. Direct in-process live-mode hold test when balance < lock cost -> VeriSubnetOnchainHoldError (rc=3)
            mock_live_client = mod.SubtensorRPCClient(
                mod.DEFAULT_TESTNET_RPC_URL, offline_fixture=_build_testnet_fixture()
            )
            mock_live_client.rpc_source = "live_https_rpc"
            with self.assertRaises(mod.VeriSubnetOnchainHoldError):
                mod.build_registration_plan_and_maybe_execute(
                    mock_live_client,
                    ss58_address=TESTNET_COLDKEY_SS58,
                    wallet_name="verisubnet_testnet",
                    hotkey_name="default",
                    execute_btcli=True,
                    env_file=None,
                    min_burn_tao=1.0,
                )

            # 4. CLI argv secret flags AND 12-word phrases rejected fail-closed rc=2 with 0 echo
            for bad_argv in (
                ["--dry-run", "--address", TESTNET_COLDKEY_SS58, "--mnemonic", dummy_words],
                ["--dry-run", "--address", TESTNET_COLDKEY_SS58, "--seed=abc"],
                ["--dry-run", "--address", TESTNET_COLDKEY_SS58, dummy_words],
            ):
                p_bad = _run_cli(bad_argv)
                self.assertEqual(p_bad.returncode, 2)
                self.assertNotIn("foxtrot", p_bad.stdout + p_bad.stderr)
                self.assertNotIn("juliet", p_bad.stdout + p_bad.stderr)

            # 5. Env file permission check: 0o644 rejected rc=2, symlink rejected rc=2, 0o600 accepted cleanly
            env_f = Path(td) / "testnet_creds.conf"
            env_f.write_text(f"BITTENSOR_TESTNET_MNEMONIC='{dummy_words}'\n", encoding="ascii")
            os.chmod(env_f, 0o644)
            with self.assertRaises(mod.VeriSubnetOnchainSecurityError):
                mod.load_testnet_mnemonic_fail_closed(env_file=str(env_f))

            os.chmod(env_f, 0o600)
            sym_env = Path(td) / "sym_creds.conf"
            os.symlink(str(env_f), str(sym_env))
            with self.assertRaises(mod.VeriSubnetOnchainSecurityError):
                mod.load_testnet_mnemonic_fail_closed(env_file=str(sym_env))

            loaded_words, src = mod.load_testnet_mnemonic_fail_closed(env_file=str(env_f))
            self.assertEqual(len(loaded_words), 12)
            self.assertEqual(src, "env_file_0600")

            # Outbound leak scanner blocks accidental mnemonic emission
            with self.assertRaises(mod.VeriSubnetOnchainSecurityError):
                mod.assert_no_secret_leak(f"leaked: {dummy_words}", loaded_words)

            # 6. Pre-exec local btcli wallet binding checks (missing -> rc=3, 0644/symlink/mismatch -> rc=2, valid -> pass)
            wallets_root = Path(td) / "wallets"
            wallets_root.mkdir()
            # Missing coldkey -> VeriSubnetOnchainHoldError (rc=3)
            with self.assertRaises(mod.VeriSubnetOnchainHoldError):
                mod.verify_local_btcli_wallet_binding(str(wallets_root), "verisubnet_testnet", TESTNET_COLDKEY_SS58)

            wdir = wallets_root / "verisubnet_testnet"
            wdir.mkdir()
            ck_p = wdir / "coldkey"
            ck_p.write_text('{"placeholder": true}\n', encoding="ascii")
            pub_p = wdir / "coldkeypub.txt"
            pub_p.write_text(json.dumps({"ss58Address": TESTNET_COLDKEY_SS58}) + "\n", encoding="ascii")

            # Permissive 0o644 coldkey -> VeriSubnetOnchainSecurityError (rc=2)
            os.chmod(ck_p, 0o644)
            with self.assertRaises(mod.VeriSubnetOnchainSecurityError):
                mod.verify_local_btcli_wallet_binding(str(wallets_root), "verisubnet_testnet", TESTNET_COLDKEY_SS58)

            # Mismatched coldkeypub.txt ss58Address (Alice != TESTNET_COLDKEY_SS58) -> rc=2
            os.chmod(ck_p, 0o600)
            pub_p.write_text(json.dumps({"ss58Address": ALICE_SS58}) + "\n", encoding="ascii")
            with self.assertRaises(mod.VeriSubnetOnchainSecurityError):
                mod.verify_local_btcli_wallet_binding(str(wallets_root), "verisubnet_testnet", TESTNET_COLDKEY_SS58)

            # Symlink coldkey -> rc=2
            real_ck = Path(td) / "external_coldkey"
            real_ck.write_text('{"placeholder": true}\n', encoding="ascii")
            os.chmod(real_ck, 0o600)
            ck_p.unlink()
            os.symlink(str(real_ck), str(ck_p))
            pub_p.write_text(json.dumps({"ss58Address": TESTNET_COLDKEY_SS58}) + "\n", encoding="ascii")
            with self.assertRaises(mod.VeriSubnetOnchainSecurityError):
                mod.verify_local_btcli_wallet_binding(str(wallets_root), "verisubnet_testnet", TESTNET_COLDKEY_SS58)

            # Valid 0o600 regular coldkey + matching coldkeypub.txt -> PASS
            ck_p.unlink()
            ck_p.write_text('{"placeholder": true}\n', encoding="ascii")
            os.chmod(ck_p, 0o600)
            wb = mod.verify_local_btcli_wallet_binding(str(wallets_root), "verisubnet_testnet", TESTNET_COLDKEY_SS58)
            self.assertTrue(wb["coldkeypub_ss58_verified"])
            self.assertEqual(wb["coldkey_mode"], "0o600")

            # Funded mock-live execute-btcli: mismatched coldkeypub.txt -> SecurityError (rc=2) BEFORE btcli;
            # matching coldkeypub.txt + 0600 coldkey -> passes binding & reaches HOLD_BTCLI_UNAVAILABLE (rc=3) when btcli absent
            pub_p.write_text(json.dumps({"ss58Address": TESTNET_COLDKEY_SS58}) + "\n", encoding="ascii")
            with self.assertRaises(mod.VeriSubnetOnchainSecurityError):
                mod.build_registration_plan_and_maybe_execute(
                    mock_live_client,
                    ss58_address=ALICE_SS58,
                    wallet_name="verisubnet_testnet",
                    hotkey_name="default",
                    execute_btcli=True,
                    env_file=str(env_f),
                    min_burn_tao=1.0,
                    wallet_path=str(wallets_root),
                )
            pub_p.write_text(json.dumps({"ss58Address": ALICE_SS58}) + "\n", encoding="ascii")
            with self.assertRaises(mod.VeriSubnetOnchainHoldError) as hold_ctx:
                mod.build_registration_plan_and_maybe_execute(
                    mock_live_client,
                    ss58_address=ALICE_SS58,
                    wallet_name="verisubnet_testnet",
                    hotkey_name="default",
                    execute_btcli=True,
                    env_file=str(env_f),
                    min_burn_tao=1.0,
                    wallet_path=str(wallets_root),
                )
            self.assertIn("HOLD_BTCLI_UNAVAILABLE", str(hold_ctx.exception))

            # Non-finite or negative --min-burn-tao rejected fail-closed rc=2
            for bad_burn in ("nan", "inf", "-inf", "-5.0"):
                p_mb = _run_cli(
                    [
                        "--check-balance",
                        "--address",
                        TESTNET_COLDKEY_SS58,
                        "--offline-rpc-fixture",
                        str(fx_path),
                        "--min-burn-tao",
                        bad_burn,
                    ]
                )
                self.assertEqual(p_mb.returncode, 2, f"failed to reject --min-burn-tao {bad_burn}")

    def test_05_ssrf_url_guard_blocks_non_https_private_loopback_and_metadata(self) -> None:
        bad_urls = [
            "http://test.finney.opentensor.ai:443",
            "https://127.0.0.1:9944",
            "https://localhost:9944",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1:443",
            "https://192.168.1.1:443",
            "https://[::1]:443",
            "https://user:pass@test.finney.opentensor.ai:443",
        ]
        for url in bad_urls:
            with self.assertRaises(mod.VeriSubnetOnchainSecurityError, msg=f"SSRF failed to block {url}"):
                mod.validate_public_https_rpc_url(url, resolve_dns=False)
            p = _run_cli(["--check-balance", "--address", TESTNET_COLDKEY_SS58, "--rpc-url", url])
            self.assertEqual(p.returncode, 2, msg=f"CLI did not reject SSRF URL {url}")

    def test_06_fail_closed_restricted_tokens_filename_and_parent_symlink_traversal_and_dups(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vso_t6_") as td:
            base = Path(td)
            fx_path = base / "testnet_fixture.json"
            fx_path.write_text(json.dumps(_build_testnet_fixture()), encoding="ascii")

            # Restricted output tokens rejected on BOTH filename AND leaf-parent directory
            for tok in mod.FORBIDDEN_OUT_TOKENS:
                bad_file = base / f"receipt_{tok}_out.json"
                pf = _run_cli(
                    [
                        "--check-balance",
                        "--address",
                        TESTNET_COLDKEY_SS58,
                        "--offline-rpc-fixture",
                        str(fx_path),
                        "--out-json",
                        str(bad_file),
                    ]
                )
                self.assertEqual(pf.returncode, 2, f"filename token {tok} not rejected")
                self.assertFalse(bad_file.exists())

                bad_parent = base / f"dir_{tok}_parent" / "clean_receipt.json"
                pp = _run_cli(
                    [
                        "--check-balance",
                        "--address",
                        TESTNET_COLDKEY_SS58,
                        "--offline-rpc-fixture",
                        str(fx_path),
                        "--out-json",
                        str(bad_parent),
                    ]
                )
                self.assertEqual(pp.returncode, 2, f"parent dir token {tok} not rejected")
                self.assertFalse(bad_parent.exists())

            # Traversal, dup flags, protected stage dir, and mutual exclusion -> rc=2
            bad_cases = [
                [],
                ["--check-balance", "--check-balance", "--address", TESTNET_COLDKEY_SS58],
                ["--dry-run", "--execute-btcli", "--address", TESTNET_COLDKEY_SS58],
                ["--check-balance", "--address", TESTNET_COLDKEY_SS58, "--out-json", "../escape.json"],
                ["--check-balance", "--address", TESTNET_COLDKEY_SS58, "--out-json", str(STAGE_ROOT / "illegal.json")],
            ]
            for argv_case in bad_cases:
                self.assertEqual(_run_cli(argv_case).returncode, 2, f"expected rc=2 for {argv_case}")

            # Pre-resolve symlink leaf AND symlink ancestor dir -> rc=2
            real_t = base / "real_out.json"
            sym_leaf = base / "sym_leaf.json"
            os.symlink(str(real_t), str(sym_leaf))
            self.assertEqual(
                _run_cli(
                    [
                        "--check-balance",
                        "--address",
                        TESTNET_COLDKEY_SS58,
                        "--offline-rpc-fixture",
                        str(fx_path),
                        "--out-json",
                        str(sym_leaf),
                    ]
                ).returncode,
                2,
            )

            real_dir = base / "real_dir"
            real_dir.mkdir()
            sym_dir = base / "sym_dir"
            os.symlink(str(real_dir), str(sym_dir))
            self.assertEqual(
                _run_cli(
                    [
                        "--check-balance",
                        "--address",
                        TESTNET_COLDKEY_SS58,
                        "--offline-rpc-fixture",
                        str(fx_path),
                        "--out-json",
                        str(sym_dir / "clean.json"),
                    ]
                ).returncode,
                2,
            )

            # Read-only 0o555 parent directory -> rc=2
            ro_dir = base / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                self.assertEqual(
                    _run_cli(
                        [
                            "--check-balance",
                            "--address",
                            TESTNET_COLDKEY_SS58,
                            "--offline-rpc-fixture",
                            str(fx_path),
                            "--out-json",
                            str(ro_dir / "clean.json"),
                        ]
                    ).returncode,
                    2,
                )
            finally:
                os.chmod(ro_dir, 0o755)

            # Duplicate JSON key & NaN fixture rejected rc=2
            dup_fx = base / "dup.json"
            dup_fx.write_text('{"a": 1, "a": 2}\n', encoding="ascii")
            self.assertEqual(
                _run_cli(["--check-balance", "--address", TESTNET_COLDKEY_SS58, "--offline-rpc-fixture", str(dup_fx)]).returncode,
                2,
            )
            nan_fx = base / "nan.json"
            nan_fx.write_text('{"x": NaN}\n', encoding="ascii")
            self.assertEqual(
                _run_cli(["--check-balance", "--address", TESTNET_COLDKEY_SS58, "--offline-rpc-fixture", str(nan_fx)]).returncode,
                2,
            )

    def test_07_stage_hygiene_pure_stdlib_mit_pin_opsec_and_sha256sums(self) -> None:
        self.assertEqual(
            hashlib.sha256((STAGE_ROOT / "LICENSE").read_bytes()).hexdigest(),
            PINNED_MIT_LICENSE_SHA256,
        )

        win_drive = "[" + chr(67) + chr(68) + chr(69) + r"]:\\(?:Bounty|Users|Cashflow)"
        opsec_re = re.compile(
            "|".join(
                [
                    "gi" + r"o\s+VN",
                    "CHU" + r"A\s+NOP",
                    "/o" + "pt/" + "bounty_vps",
                    "/o" + "pt/" + "bounty/cashflow",
                    "/ro" + "ot/" + r"\.gemini",
                    "ro-" + "nobody",
                    "bw" + "rap",
                    "IN" + "C-01",
                    win_drive,
                    r"#32[589]\b",
                    r"#33[246789]\b",
                    "#" + "860" + r"8\b",
                ]
            ),
            re.IGNORECASE,
        )
        stdlib_names = set(getattr(sys, "stdlib_module_names", ()))
        found = []
        for dp, dns, fns in os.walk(STAGE_ROOT, followlinks=False):
            for d in list(dns):
                p = Path(dp) / d
                self.assertFalse(p.is_symlink())
                self.assertNotEqual(d, "__pycache__")
            for fn in sorted(fns):
                p = Path(dp) / fn
                self.assertFalse(p.is_symlink())
                rel = p.relative_to(STAGE_ROOT).as_posix()
                self.assertFalse(rel.startswith(".github/"))
                raw = p.read_bytes()
                self.assertNotIn(b"\r", raw, f"CR in {rel}")
                self.assertNotIn(b"\x00", raw, f"NUL in {rel}")
                txt = raw.decode("ascii")
                self.assertIsNone(opsec_re.search(txt), f"OPSEC token matched in {rel}")
                if rel != "SHA256SUMS.txt":
                    found.append(rel)
                if rel.endswith(".py"):
                    tree = ast.parse(txt, filename=rel)
                    for node in ast.walk(tree):
                        self.assertNotIsInstance(node, ast.Assert, f"assert in {rel}")
                        if isinstance(node, ast.ExceptHandler):
                            self.assertIsNotNone(node.type, f"bare except in {rel}")
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                top = alias.name.split(".")[0]
                                self.assertTrue(
                                    top in stdlib_names or top == "verisubnet_testnet_onchain",
                                    f"non-stdlib import {top} in {rel}",
                                )
                        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                            top = node.module.split(".")[0]
                            self.assertTrue(
                                top in stdlib_names or top == "verisubnet_testnet_onchain",
                                f"non-stdlib import {top} in {rel}",
                            )
        self.assertEqual(sorted(found), EXPECTED_STAGE_FILES)

        sums_p = STAGE_ROOT / "SHA256SUMS.txt"
        if sums_p.is_file():
            lines = [ln for ln in sums_p.read_text(encoding="ascii").splitlines() if ln.strip()]
            self.assertEqual(len(lines), len(EXPECTED_STAGE_FILES))
            for ln in lines:
                dig, rel = ln.split("  ", 1)
                self.assertEqual(hashlib.sha256((STAGE_ROOT / rel).read_bytes()).hexdigest(), dig)


if __name__ == "__main__":
    unittest.main()
