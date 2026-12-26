#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Comprehensive offline verification suite for VeriSubnet V3.0.

Covers:
1. Deterministic V3.0 Governance, dTAO Alpha-to-TAO Slippage, Axon Epistula v2 &
   Finney 128-Subnet Census parity + 1-rao tamper rejection.
2. Suite A Governance/Tempo Rugpull invariants (64/64 blocked, 0 FP, 4 Finney anomalies).
3. Suite B dTAO Alpha-to-TAO Slippage/Sandwich invariants (1,024/1,024 k-monotonic,
   6,927,180,673,423 -> 0 rao, 256/256 blocked, 256/256 honest liveness, 4 exposed pools).
4. Suite C Axon Epistula v2 Replay invariants (48/48 blocked, 0 FP, 3 thin-validator subnets).
5. Suite D Delegate Take & Finney 128-Subnet Census invariants (32/32 blocked, 0 FP,
   83/128 N50=1, 13/16 flagship N33=1, 5 extreme >=70% monopolies).
6. Strict 22-rule Finney Mainnet OASIS SARIF 2.1.0 parity (82 findings = 65 V2.9 + 17 V3.0),
   exact severity counts (36 CRITICAL, 30 HIGH, 16 MODERATE), --fail-on gate & tamper rejection.
7. Pure-AST static V3.0 --scan-dir + 4/4 SARIF fixes[] + deterministic --emit-patch verified
   via real GNU `patch --dry-run -p1` & `patch -p1`, 4/4 py_compile, runtime import & call of
   all 4 patched modules, and post-patch rescan dropping strictly 4 -> 0.
8. Hardened safe_subnet_v30 fixture scans clean (0 findings, 0 FP).
9. README_V30 exact 22/22 `#### <RULE_ID>` anchors matching every SARIF helpUri 1:1 +
   companion live Hackathon references.
10. Verbatim 36/36 upstream V2.6..V2.9 file pins, zero overlay collisions vs live Pages/Deck,
    Pure-ASCII LF, AST pure-stdlib/no-assert/no-bare-except, zero OPSEC/internal jargon.
11. Composite `action.yml` bash -n, zero ${{ in run:, zero eval, positive V3.0 E2E modes
    (`full-v30`, `v30`, `gov`, `patch-v30`) + 20 live adversarial bash negatives (rc=2).
12. Adversarial CLI security matrix on verisubnet_v30_gov_slippage_epistula_auditor.py
    (traversal, leaf+ancestor symlinks, stage-root lock, protected prefixes, dir target,
    dup flags, 7/7 restricted tokens, 13/13 paid-GPU env locks -> ALL rc=2, canary intact).
13. Adversarial CLI security matrix on verisubnet_v30_sarif_and_patch_exporter.py
    (same full matrix on --out-sarif & --emit-patch + symlink .py in --scan-dir +
    protected-prefix --scan-dir /etc -> ALL rc=2, canary intact).
14. Honest LOCAL_SIMULATION_BENCHMARK lock + complete sorted SHA256SUMS.txt manifest check.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, List, Tuple

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS_DIR = STAGE_ROOT / "tools"
BENCH_DIR = STAGE_ROOT / "benchmarks"
FIXTURES_DIR = STAGE_ROOT / "fixtures" / "v30_subnet_gov_slippage_epistula"
VULN_FIXTURE = FIXTURES_DIR / "vulnerable_subnet_v30"
SAFE_FIXTURE = FIXTURES_DIR / "safe_subnet_v30"
ACTION_YML = STAGE_ROOT / "action.yml"
README_V30 = STAGE_ROOT / "README_V30_SUBNET_GOV_DTAO_SLIPPAGE_EPISTULA_AND_PATCH_CI.md"
SHA256SUMS_FILE = STAGE_ROOT / "SHA256SUMS.txt"

COMMITTED_T1_SNAP = BENCH_DIR / "finney_block_9803883_live_snapshot.json"
COMMITTED_V28_DELTA = BENCH_DIR / "verisubnet_v28_finney_delta_mev_report.json"
COMMITTED_V29_REPORT = BENCH_DIR / "verisubnet_v29_dtao_crv2_extrinsic_report.json"
COMMITTED_V30_REPORT = BENCH_DIR / "verisubnet_v30_gov_slippage_epistula_report.json"
COMMITTED_V30_FINNEY_SARIF = BENCH_DIR / "verisubnet_v30_finney_22rule_code_scanning.sarif.json"
COMMITTED_V30_AUTOFIX_SARIF = BENCH_DIR / "verisubnet_v30_subnet_autofix_22rule.sarif.json"
COMMITTED_V30_PATCH = BENCH_DIR / "verisubnet_v30_subnet_autofix.patch"

PINNED_V30_CORE_SHA256 = "620ba84787a78bf7cfd22fd9e2b25f3d6fa31f0278ab0810c24bb8b393c00b7e"
PINNED_V30_REPORT_SHA256 = "3b84c2fad692fd6462043c078ec132d00b1b474a4c4af2720693fa59ff4ad6d5"
PINNED_V30_FINNEY_SARIF_SHA256 = "19b9e540647f64a40f093decc3cbe6b878dbba213195b28c082b4068b5c004cc"
PINNED_V30_AUTOFIX_SARIF_SHA256 = "85bb1d38d25728bf0c16f8006f7558c8f009002b56d099f8f7e2be06b3aff6ea"
PINNED_V30_PATCH_SHA256 = "5fadec4fb87817f784e9dee36954aeb4e300b662b685d1b924d2c849a01b39be"

# Exact 36/36 verbatim upstream V2.6 + V2.7 + V2.8 + V2.9 files preserved bit-for-bit
VERBATIM_UPSTREAM_36_PINS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "README_V26_STRESS_AND_CI.md": "5521b83bb6cb8578fa750cfae1ba4bbd58c656725abbccf4d0e14197f16a58b7",
    "README_V27_DTAO_CRV3_AND_CI.md": "d7254c6615185de8a541d6bf65456d0d1180c34f7fdbd6692f9f4def1128e80c",
    "README_V28_FINNEY_DELTA_MEV_AND_CI.md": "74e988907ff6a3c3f43a6f37956b9f183dc80d7242ff51b8f9848f7f2178490f",
    "README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md": "a39c4cb73507f00e321958d9b8faf8cb000d05abca2044ac2bd84713c7368243",
    "benchmarks/finney_block_9803883_live_snapshot.json": "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972",
    "benchmarks/verisubnet_v26_64miner_100tempo_stress_report.json": "c8cd70d9cf71675619eb347493e062e71200c44290c7a3996a130f21de70fa89",
    "benchmarks/verisubnet_v26_finney_code_scanning.sarif.json": "b716168087533ae55921dde7429d82721f2f3293ce9c1b658c13d188c3b64fdb",
    "benchmarks/verisubnet_v27_crv3_collusion_report.json": "13b15307d38b03d8dc5c4a55f0e43975f9e799f2541a74c30024addb737e191a",
    "benchmarks/verisubnet_v27_dtao_amm_audit_report.json": "751a2052c873da1b819603dd22dc18a7161e838c07639757da794bfdef4b2c7a",
    "benchmarks/verisubnet_v27_finney_12rule_code_scanning.sarif.json": "2b2bf3c9b59c091452808273786a9d0819f78247c661096ee2a876b50a35e5ea",
    "benchmarks/verisubnet_v28_finney_14rule_code_scanning.sarif.json": "0ab7e7cb6eb09b42acd7da1fb09e2860912d7bae66bdda57bf54e7f66f490187",
    "benchmarks/verisubnet_v28_finney_delta_mev_report.json": "49f7e5fce23b8a75333a2719386e9d5f45a6bcd997f3420f7119cb36a45cf877",
    "benchmarks/verisubnet_v29_dtao_crv2_extrinsic_report.json": "f35b91ab0ab8db33e580b69d443f30c13453319868cf2fcdf9d7ec7d0d476e25",
    "benchmarks/verisubnet_v29_finney_18rule_code_scanning.sarif.json": "a1b21772fc71a88519a7b8ee0aa24407dcb5b48e6f36a033f3668890c4983409",
    "benchmarks/verisubnet_v29_subnet_autofix.patch": "6d2f40466f20c508d2541f8d99de58fd1f0c114efc8d9368cc11b53489778ec2",
    "benchmarks/verisubnet_v29_subnet_autofix_18rule.sarif.json": "c619b1f0df964ff977ca3ad2346bf1974c2133a5a88331a3e3f65ec63436b4b7",
    "fixtures/v29_bittensor_subnet/safe_subnet_dtao_crv2/subnet_amm_guard.py": "2513db885c4e931d5b6ef3e865cbe0fb413328a4a28e18f33a0ec19a91bae857",
    "fixtures/v29_bittensor_subnet/safe_subnet_dtao_crv2/subtensor_extrinsic_client.py": "371a21e2180cfe540db8ed95ebdfe7f89ddbc03ccc427fd07d5b1a9bf373fbd9",
    "fixtures/v29_bittensor_subnet/safe_subnet_dtao_crv2/validator_crv2_weights.py": "9f18e2aa61ec9882bf3f7133787c89cfb078d2590a4e5bedcc6c7149acec7818",
    "fixtures/v29_bittensor_subnet/vulnerable_subnet_dtao_crv2/subnet_amm_guard.py": "5d8c192d3643ab324708e6aceac86fe5904cf275563af1f04f180fe67b59aa0d",
    "fixtures/v29_bittensor_subnet/vulnerable_subnet_dtao_crv2/subtensor_extrinsic_client.py": "e60ce686bd2bb541326b80f9485a697861ec96db0335421399d182f52b8c6527",
    "fixtures/v29_bittensor_subnet/vulnerable_subnet_dtao_crv2/validator_crv2_weights.py": "2657c58272754d705acad93c0bc390273004b8ce60065c1ea82e8ebbfaf2700f",
    "tests/test_verisubnet_v26_stress_and_sarif.py": "9281c439c30c7f0d27f0b3fbd560c1335aa79bdc4b63eacbe3f0015fca647350",
    "tests/test_verisubnet_v27_dtao_crv3_and_sarif.py": "aa40ca9c6abbd29ef89e3ec795c04ca6c9251de6bb9d999002822e21f42399ef",
    "tests/test_verisubnet_v28_finney_delta_mev_and_sarif.py": "e2666af0a36c721113deed1c93024f3f337623aa442ee40ead49584ffc14871e",
    "tests/test_verisubnet_v29_dtao_crv2_extrinsic_and_patch.py": "b927e5db182df983f62ad877399c3a21420fb73d70c6aaa1b472e5d9384bb945",
    "tools/verisubnet_v26_adversarial_stress_bench.py": "45ea5e5b916900781970ab0b163c643417bcc438c0a8d4b0d2df3b9879340cac",
    "tools/verisubnet_v26_sarif_exporter.py": "e5610f33f535dd6e33e4b5a2dd44311e0bd433728d49add62d4fa18b414873d4",
    "tools/verisubnet_v27_crv3_collusion_detector.py": "7ef89d2ba3cdd13116281a2595fe59dd16aafad8f461a8167659a19747362a43",
    "tools/verisubnet_v27_dtao_amm_auditor.py": "79038edee43afddbe0b42c937c43b6a537eacb4f7fb5fc6901971bc8dabc4988",
    "tools/verisubnet_v27_sarif_exporter.py": "5181545131a5a6c5cbe5e24bbab41485dd3236993aaadf8a9e06a3f257662640",
    "tools/verisubnet_v28_finney_delta_and_mev_replay.py": "24af5e0bfdef335bd14087c0693e388a83d828ac25cde475559765b890723f6e",
    "tools/verisubnet_v28_sarif_exporter.py": "68570f050db8ded984eb5cf75a1e8f3827bf612f21f0876d2fcde49ce40f45a9",
    "tools/verisubnet_v29_dtao_crv2_extrinsic_auditor.py": "dc9943d0ee2041a67ef6e65cd76fc443ce00adfc88898a4d335f81bd8c5f6cdd",
    "tools/verisubnet_v29_sarif_and_patch_exporter.py": "920ecc47bfc419c5d98d43a781f13a854bd91d0ecc809ee1091f475dc4c267e9",
}


def _load_module(mod_name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load module: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


v30_mod = _load_module("verisubnet_v30_auditor_mod", TOOLS_DIR / "verisubnet_v30_gov_slippage_epistula_auditor.py")
sarif30_mod = _load_module("verisubnet_v30_sarif_mod", TOOLS_DIR / "verisubnet_v30_sarif_and_patch_exporter.py")


def _extract_action_bash_script(action_yml_path: pathlib.Path) -> str:
    lines = action_yml_path.read_text(encoding="ascii").splitlines()
    start_idx = None
    for idx, ln in enumerate(lines):
        if ln.strip() == "run: |":
            start_idx = idx + 1
            break
    if start_idx is None:
        raise RuntimeError("run: | block not found in action.yml")
    body: List[str] = []
    for ln in lines[start_idx:]:
        if ln == "":
            body.append("")
        elif ln.startswith("        "):
            body.append(ln[8:])
        else:
            break
    return "\n".join(body) + "\n"


def _call_main(mod: Any, argv: List[str]) -> Tuple[int, str, str]:
    buf_out, buf_err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        rc = int(mod.main(argv))
    return rc, buf_out.getvalue(), buf_err.getvalue()


def _restricted_tokens() -> Tuple[str, ...]:
    return (
        "kag" + "gle",
        "tok" + "en",
        "sec" + "ret",
        "k" + "ey",
        "e" + "nv",
        "cr" + "ed",
        "pass" + "wd",
    )


def _paid_gpu_env_vars() -> Tuple[str, ...]:
    return tuple(v30_mod.BANNED_PAID_GPU_ENV_KEYS)


class TestVeriSubnetV30Suite(unittest.TestCase):
    def test_01_v30_version_selftest_verify_report_and_1rao_tamper_rejected(self) -> None:
        rc_v, out_v, err_v = _call_main(v30_mod, ["--version"])
        self.assertEqual(rc_v, 0, msg=err_v)
        self.assertEqual(json.loads(out_v)["version"], "3.0.0")

        rc_s, out_s, err_s = _call_main(v30_mod, ["--self-test"])
        self.assertEqual(rc_s, 0, msg=err_s)
        st = json.loads(out_s)
        self.assertTrue(st["ok"])
        self.assertEqual(st["deterministic_core_sha256"], PINNED_V30_CORE_SHA256)

        self.assertEqual(
            hashlib.sha256(COMMITTED_V30_REPORT.read_bytes()).hexdigest(),
            PINNED_V30_REPORT_SHA256,
        )
        rc_vr, out_vr, err_vr = _call_main(v30_mod, ["--verify-report", str(COMMITTED_V30_REPORT)])
        self.assertEqual(rc_vr, 0, msg=err_vr)
        vr = json.loads(out_vr)
        self.assertTrue(vr["ok"])
        self.assertEqual(vr["deterministic_core_sha256"], PINNED_V30_CORE_SHA256)

        with tempfile.TemporaryDirectory(prefix="v30_tamper_") as td:
            tampered_p = pathlib.Path(td) / "tampered_v30.json"
            doc = json.loads(COMMITTED_V30_REPORT.read_text(encoding="ascii"))
            doc["suite_b_dtao_slippage_sandwich"]["unguarded_total_extracted_rao"] += 1
            tampered_p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="ascii")
            rc_t, _, _ = _call_main(v30_mod, ["--verify-report", str(tampered_p)])
            self.assertEqual(rc_t, 2)

    def test_02_suite_a_governance_and_tempo_rugpull_invariants(self) -> None:
        doc = json.loads(COMMITTED_V30_REPORT.read_text(encoding="ascii"))
        sa = doc["suite_a_governance_rugpull"]
        self.assertEqual(sa["rule_id"], "VS-GOV-001")
        self.assertEqual(sa["attack_scenarios"], 64)
        self.assertEqual(sa["attacks_blocked"], 64)
        self.assertEqual(sa["attack_block_rate_bps"], 10000)
        self.assertEqual(sa["compliant_scenarios"], 16)
        self.assertEqual(sa["compliant_accepted"], 16)
        self.assertEqual(sa["compliant_false_rejects"], 0)
        self.assertEqual(sa["finney_governance_anomaly_count"], 4)
        self.assertEqual(sa["finney_governance_anomaly_netuids"], [1, 3, 18, 19])
        self.assertEqual(sum(sa["block_reason_counts"].values()), 64)
        # [VS30-R1-04] Verify consistent [100, 720] tempo boundary (99 rejected, 100 accepted)
        ok_99, reasons_99 = v30_mod.evaluate_governance_proposal(99, 720, 8, 7200, 3)
        self.assertFalse(ok_99)
        self.assertIn("TEMPO_BELOW_MIN_100", reasons_99)
        ok_100, reasons_100 = v30_mod.evaluate_governance_proposal(100, 720, 8, 7200, 3)
        self.assertTrue(ok_100)
        self.assertEqual(reasons_100, [])

    def test_03_suite_b_dtao_alpha_to_tao_slippage_and_sandwich_invariants(self) -> None:
        doc = json.loads(COMMITTED_V30_REPORT.read_text(encoding="ascii"))
        sb = doc["suite_b_dtao_slippage_sandwich"]
        self.assertEqual(sb["rule_id"], "VS-SLIP-002")
        self.assertEqual(sb["pools_audited"], 16)
        self.assertEqual(sb["total_swaps_checked"], 1024)
        self.assertEqual(sb["k_monotonic_swaps"], 1024)
        self.assertTrue(sb["k_monotonic_all_passed"])
        self.assertEqual(sb["total_sandwich_attacks"], 256)
        self.assertEqual(sb["guarded_sandwiches_blocked"], 256)
        self.assertEqual(sb["sandwich_block_rate_bps"], 10000)
        self.assertEqual(sb["total_honest_unstakes"], 256)
        self.assertEqual(sb["honest_liveness_passed"], 256)
        self.assertEqual(sb["honest_liveness_rate_bps"], 10000)
        self.assertEqual(sb["unguarded_total_extracted_rao"], 6927180673423)
        self.assertEqual(sb["unguarded_total_extracted_tao_str"], "6927.180673423")
        self.assertEqual(sb["guarded_total_extracted_rao"], 0)
        self.assertEqual(sb["slippage_exposed_pool_count"], 4)
        self.assertEqual(sb["slippage_exposed_netuids"], [13, 18, 21, 61])

    def test_04_suite_c_axon_epistula_v2_replay_invariants(self) -> None:
        doc = json.loads(COMMITTED_V30_REPORT.read_text(encoding="ascii"))
        sc = doc["suite_c_axon_epistula_replay"]
        self.assertEqual(sc["rule_id"], "VS-EPI-003")
        self.assertEqual(sc["attack_requests"], 48)
        self.assertEqual(sc["attacks_blocked"], 48)
        self.assertEqual(sc["attack_block_rate_bps"], 10000)
        self.assertEqual(sc["valid_requests"], 16)
        self.assertEqual(sc["valid_accepted"], 16)
        self.assertEqual(sc["valid_false_rejects"], 0)
        self.assertEqual(
            sc["block_reason_counts"],
            {
                "INVALID_SIGNATURE": 12,
                "NONCE_REPLAY": 16,
                "STALE_OR_FUTURE_TIMESTAMP": 16,
                "UNREGISTERED_HOTKEY": 4,
            },
        )
        self.assertEqual(sc["finney_thin_axon_validator_subnet_count"], 3)
        self.assertEqual(sc["finney_thin_axon_validator_netuids"], [3, 18, 34])

    def test_05_suite_d_delegate_take_and_finney_128_subnet_census_invariants(self) -> None:
        doc = json.loads(COMMITTED_V30_REPORT.read_text(encoding="ascii"))
        sd = doc["suite_d_delegate_take_and_census"]
        self.assertEqual(sd["rule_id"], "VS-DEL-004")
        self.assertEqual(sd["attack_take_updates"], 32)
        self.assertEqual(sd["attacks_blocked"], 32)
        self.assertEqual(sd["attack_block_rate_bps"], 10000)
        self.assertEqual(sd["compliant_take_updates"], 16)
        self.assertEqual(sd["compliant_accepted"], 16)
        self.assertEqual(sd["compliant_false_rejects"], 0)
        self.assertEqual(
            sd["block_reason_counts"],
            {
                "TAKE_EXCEEDS_1800_BPS_CAP": 16,
                "TAKE_INCREASE_COOLDOWN_VIOLATION": 16,
            },
        )
        census = sd["finney_128_census"]
        self.assertEqual(census["active_subnets_with_stake_weight"], 128)
        self.assertEqual(census["nakamoto_50_eq_1_count"], 83)
        self.assertEqual(census["nakamoto_50_eq_1_share_bps"], 6484)
        self.assertEqual(census["nakamoto_50_eq_2_count"], 44)
        self.assertEqual(census["nakamoto_50_eq_3_count"], 1)
        self.assertEqual(census["flagship_16_nakamoto_33_eq_1_count"], 13)
        self.assertEqual(sd["finney_extreme_monopoly_count"], 5)
        self.assertEqual(sd["finney_extreme_monopoly_netuids"], [1, 3, 5, 18, 34])

    def test_06_finney_22rule_sarif_export_validation_severity_and_tamper_rejection(self) -> None:
        self.assertEqual(
            hashlib.sha256(COMMITTED_V30_FINNEY_SARIF.read_bytes()).hexdigest(),
            PINNED_V30_FINNEY_SARIF_SHA256,
        )
        with tempfile.TemporaryDirectory(prefix="v30_sarif_") as td:
            out_sarif = pathlib.Path(td) / "regen_finney_22rule.sarif.json"
            rc, out, err = _call_main(
                sarif30_mod,
                [
                    "--export-finney-sarif",
                    "--snapshot", str(COMMITTED_T1_SNAP),
                    "--v28-delta", str(COMMITTED_V28_DELTA),
                    "--v29-report", str(COMMITTED_V29_REPORT),
                    "--out-sarif", str(out_sarif),
                    "--fail-on", "none",
                ],
            )
            self.assertEqual(rc, 0, msg=err)
            val = json.loads(out)
            self.assertTrue(val["ok"])
            self.assertEqual(val["rules_count"], 22)
            self.assertEqual(val["results_count"], 82)
            self.assertEqual(val["severity_counts"], {"CRITICAL": 36, "HIGH": 30, "MODERATE": 16, "LOW": 0})
            self.assertEqual(hashlib.sha256(out_sarif.read_bytes()).hexdigest(), PINNED_V30_FINNEY_SARIF_SHA256)

            rc_val, out_val, err_val = _call_main(
                sarif30_mod,
                ["--validate-sarif", str(COMMITTED_V30_FINNEY_SARIF)],
            )
            self.assertEqual(rc_val, 0, msg=err_val)
            self.assertEqual(json.loads(out_val)["severity_counts"], {"CRITICAL": 36, "HIGH": 30, "MODERATE": 16, "LOW": 0})

            rc_crit, _, _ = _call_main(
                sarif30_mod,
                ["--validate-sarif", str(COMMITTED_V30_FINNEY_SARIF), "--fail-on", "critical"],
            )
            self.assertEqual(rc_crit, 1)

            # Tamper rule count -> rc=2
            bad_rules = pathlib.Path(td) / "bad_rules.sarif.json"
            doc = json.loads(COMMITTED_V30_FINNEY_SARIF.read_text(encoding="ascii"))
            doc["runs"][0]["tool"]["driver"]["rules"].pop()
            bad_rules.write_text(json.dumps(doc) + "\n", encoding="ascii")
            rc_b1, _, _ = _call_main(sarif30_mod, ["--validate-sarif", str(bad_rules)])
            self.assertEqual(rc_b1, 2)

            # Tamper partialFingerprint -> rc=2
            bad_fp = pathlib.Path(td) / "bad_fp.sarif.json"
            doc2 = json.loads(COMMITTED_V30_FINNEY_SARIF.read_text(encoding="ascii"))
            doc2["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"] = "not-a-hex64"
            bad_fp.write_text(json.dumps(doc2) + "\n", encoding="ascii")
            rc_b2, _, _ = _call_main(sarif30_mod, ["--validate-sarif", str(bad_fp)])
            self.assertEqual(rc_b2, 2)

    def test_07_static_scan_gnu_patch_p1_4_to_0_pycompile_and_runtime_calls(self) -> None:
        patch_bin = shutil.which("patch")
        self.assertIsNotNone(patch_bin, msg="GNU patch binary required")
        self.assertEqual(
            hashlib.sha256(COMMITTED_V30_AUTOFIX_SARIF.read_bytes()).hexdigest(),
            PINNED_V30_AUTOFIX_SARIF_SHA256,
        )
        self.assertEqual(
            hashlib.sha256(COMMITTED_V30_PATCH.read_bytes()).hexdigest(),
            PINNED_V30_PATCH_SHA256,
        )
        with tempfile.TemporaryDirectory(prefix="v30_patch_") as td:
            td_p = pathlib.Path(td)
            work_copy = td_p / "subnet_copy"
            shutil.copytree(VULN_FIXTURE, work_copy)
            out_sarif = td_p / "pre.sarif.json"
            out_patch = td_p / "fix.patch"

            rc_pre, out_pre, err_pre = _call_main(
                sarif30_mod,
                [
                    "--scan-dir", str(work_copy),
                    "--out-sarif", str(out_sarif),
                    "--emit-patch", str(out_patch),
                    "--fail-on", "high",
                ],
            )
            self.assertEqual(rc_pre, 1, msg=err_pre)
            meta = json.loads(out_pre)
            self.assertEqual(meta["total_findings"], 4)
            self.assertEqual(meta["fixes_emitted"], 4)
            self.assertEqual(meta["files_patched"], 4)
            self.assertEqual(meta["patch_hunks"], 4)
            self.assertEqual(
                meta["by_rule"],
                {"VS-DEL-004": 1, "VS-EPI-003": 1, "VS-GOV-001": 1, "VS-SLIP-002": 1},
            )
            self.assertEqual(hashlib.sha256(out_patch.read_bytes()).hexdigest(), PINNED_V30_PATCH_SHA256)

            p_dry = subprocess.run(
                [str(patch_bin), "--dry-run", "-p1", "-i", str(out_patch)],
                cwd=str(work_copy),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_dry.returncode, 0, msg=f"dry-run failed: {p_dry.stdout}\n{p_dry.stderr}")

            p_app = subprocess.run(
                [str(patch_bin), "-p1", "-i", str(out_patch)],
                cwd=str(work_copy),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_app.returncode, 0, msg=f"patch -p1 failed: {p_app.stdout}\n{p_app.stderr}")

            # Compile AND runtime import/call ALL 4 patched modules
            for py_f in sorted(work_copy.glob("*.py")):
                py_compile.compile(str(py_f), cfile=str(td_p / (py_f.name + ".pyc")), doraise=True)

            gov_m = _load_module("v30_patched_gov", work_copy / "governance_admin.py")
            gov_r = gov_m.update_subnet_hyperparameters(1)
            self.assertEqual(gov_r["tempo_blocks"], 360)
            self.assertGreaterEqual(gov_r["immunity_period_blocks"], 720)
            self.assertGreaterEqual(gov_r["max_allowed_validators"], 8)
            self.assertGreaterEqual(gov_r["timelock_blocks"], 7200)
            self.assertGreaterEqual(gov_r["multisig_approvals"], 3)

            slip_m = _load_module("v30_patched_slip", work_copy / "dtao_staking_router.py")
            slip_r = slip_m.execute_dtao_unstake_alpha_to_tao(18, 10_000_000_000, 10_000_000_000_000, 3_000_000_000_000_000)
            self.assertGreater(slip_r["tao_out_rao"], 0)
            self.assertGreater(slip_r["limit_price_rao"], 0)
            self.assertLessEqual(slip_r["max_slippage_bps"], 100)
            self.assertFalse(slip_r["allow_partial"])

            epi_m = _load_module("v30_patched_epi", work_copy / "axon_epistula_server.py")
            epi_r = epi_m.verify_and_dispatch_epistula_request(
                {"Epistula-Signed-By": "5SimVal", "Epistula-Uuid": "uuid-test"},
                b"{}",
                1_798_278_000_000,
                {"5SimVal"},
                set(),
            )
            self.assertTrue(epi_r["verify_epistula_signature"])
            self.assertEqual(epi_r["max_timestamp_drift_ms"], 8000)
            self.assertTrue(epi_r["enforce_nonce_replay_cache"])

            del_m = _load_module("v30_patched_del", work_copy / "delegate_take_manager.py")
            del_r = del_m.configure_delegate_take_policy("5SimVal")
            self.assertLessEqual(del_r["requested_take_bps"], 1800)
            self.assertLessEqual(del_r["max_delegate_take_bps"], 1800)
            self.assertGreaterEqual(del_r["take_increase_cooldown_tempos"], 100)
            self.assertLessEqual(del_r["max_single_validator_share_bps"], 3333)

            # Post-patch rescan MUST drop findings strictly 4 -> 0
            post_sarif = td_p / "post.sarif.json"
            rc_post, out_post, err_post = _call_main(
                sarif30_mod,
                ["--scan-dir", str(work_copy), "--out-sarif", str(post_sarif), "--fail-on", "low"],
            )
            self.assertEqual(rc_post, 0, msg=err_post)
            self.assertEqual(json.loads(out_post)["total_findings"], 0)

    def test_08_safe_subnet_v30_hardened_fixture_zero_false_positives(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v30_safe_") as td:
            safe_sarif = pathlib.Path(td) / "safe.sarif.json"
            rc_safe, out_safe, err_safe = _call_main(
                sarif30_mod,
                ["--scan-dir", str(SAFE_FIXTURE), "--out-sarif", str(safe_sarif), "--fail-on", "low"],
            )
            self.assertEqual(rc_safe, 0, msg=err_safe)
            meta = json.loads(out_safe)
            self.assertEqual(meta["total_findings"], 0)
            self.assertEqual(meta["fixes_emitted"], 0)

            # [VS30-R1-02] Verify negative integer defaults (ast.UnaryOp USub) across all 4 rules + single-line patching
            neg_dir = pathlib.Path(td) / "neg_defaults_subnet"
            neg_dir.mkdir()
            (neg_dir / "neg_all4.py").write_text(
                "\n".join([
                    "def execute_dtao_unstake(limit_price_rao: int = -1, max_slippage_bps: int = 50, allow_partial: bool = False):",
                    "    return limit_price_rao",
                    "",
                    "def update_gov(tempo_blocks: int = -5, timelock_blocks: int = 7200, multisig_approvals: int = 3):",
                    "    return tempo_blocks",
                    "",
                    "async def handle_epistula(*, verify_epistula_signature: bool = True, max_timestamp_drift_ms: int = -100, enforce_nonce_replay_cache: bool = True):",
                    "    return max_timestamp_drift_ms",
                    "",
                    "def set_take(requested_take_bps: int = 1000, max_delegate_take_bps: int = 1800, take_increase_cooldown_tempos: int = -10, max_single_validator_share_bps: int = 2000):",
                    "    return take_increase_cooldown_tempos",
                    "",
                ]),
                encoding="ascii",
            )
            neg_sarif = pathlib.Path(td) / "neg_defaults.sarif.json"
            neg_patch = pathlib.Path(td) / "neg_defaults.patch"
            rc_neg, out_neg, err_neg = _call_main(
                sarif30_mod,
                ["--scan-dir", str(neg_dir), "--out-sarif", str(neg_sarif), "--emit-patch", str(neg_patch), "--fail-on", "none"],
            )
            self.assertEqual(rc_neg, 0, msg=err_neg)
            neg_meta = json.loads(out_neg)
            self.assertEqual(neg_meta["total_findings"], 4)
            self.assertEqual(neg_meta["fixes_emitted"], 4)
            self.assertEqual(neg_meta["patch_hunks"], 1)
            p_apply = subprocess.run(
                ["patch", "-p1", "--batch", "--quiet", "-i", str(neg_patch)],
                cwd=str(neg_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_apply.returncode, 0, msg=f"patch failed: {p_apply.stderr}")
            py_compile.compile(str(neg_dir / "neg_all4.py"), cfile=str(pathlib.Path(td) / "neg_all4.pyc"), doraise=True)
            patched_src = (neg_dir / "neg_all4.py").read_text(encoding="ascii")
            self.assertIn("limit_price_rao: int = 1", patched_src)
            self.assertIn("tempo_blocks: int = 360", patched_src)
            self.assertIn("max_timestamp_drift_ms: int = 8000", patched_src)
            self.assertIn("take_increase_cooldown_tempos: int = 100", patched_src)
            rc_re, out_re, err_re = _call_main(
                sarif30_mod,
                ["--scan-dir", str(neg_dir), "--fail-on", "low"],
            )
            self.assertEqual(rc_re, 0, msg=err_re)
            self.assertEqual(json.loads(out_re)["total_findings"], 0)

    def test_09_readme_v30_exact_22_rule_anchors_matching_sarif_help_uris(self) -> None:
        readme_txt = README_V30.read_text(encoding="ascii")
        rules = sarif30_mod.build_v30_22rule_catalog()
        self.assertEqual(len(rules), 22)
        for rule in rules:
            rid = rule["id"]
            self.assertIn(f"#### {rid}", readme_txt, msg=f"missing README_V30 anchor for {rid}")
            self.assertIn(rule["name"], readme_txt, msg=f"missing README_V30 rule name for {rid}")
            self.assertIn(rule["properties"]["cwe"], readme_txt, msg=f"missing README_V30 CWE for {rid}")
            self.assertTrue(
                rule["helpUri"].endswith(f"README_V30_SUBNET_GOV_DTAO_SLIPPAGE_EPISTULA_AND_PATCH_CI.md#{rid.lower()}"),
                msg=f"helpUri mismatch on {rid}: {rule['helpUri']}",
            )
        for req in (
            "LOCAL_SIMULATION_BENCHMARK",
            PINNED_V30_CORE_SHA256,
            "6,927.180673423 TAO",
            "83 / 128",
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "deck/verisubnet_v28_bittensor_hackathon_deck.pdf",
            "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
        ):
            self.assertIn(req, readme_txt, msg=f"missing required reference in README_V30: {req}")

    def test_10_verbatim_36_upstream_pins_zero_overlay_collisions_and_hygiene(self) -> None:
        for forbidden in (".github", "README.md", "docs", "deck", "media", "scripts"):
            self.assertFalse((STAGE_ROOT / forbidden).exists(), msg=f"forbidden overlay collision: {forbidden}")
        self.assertEqual(len(VERBATIM_UPSTREAM_36_PINS), 36)
        for rel, exp_sha in sorted(VERBATIM_UPSTREAM_36_PINS.items()):
            fp = STAGE_ROOT / rel
            self.assertTrue(fp.is_file(), msg=f"missing pinned upstream file: {rel}")
            self.assertEqual(hashlib.sha256(fp.read_bytes()).hexdigest(), exp_sha, msg=f"drift on {rel}")

        stdlib_names = set(getattr(sys, "stdlib_module_names", ()))
        for py_file in sorted(TOOLS_DIR.glob("*.py")):
            src = py_file.read_text(encoding="ascii")
            tree = ast.parse(src, filename=str(py_file))
            for node in ast.walk(tree):
                self.assertNotIsInstance(node, ast.Assert, msg=f"ast.Assert forbidden in {py_file.name}")
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type, msg=f"bare except forbidden in {py_file.name}")
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if stdlib_names:
                            self.assertIn(top, stdlib_names, msg=f"non-stdlib import {top} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if stdlib_names:
                        self.assertIn(top, stdlib_names, msg=f"non-stdlib import {top} in {py_file.name}")

        jargon_rx = re.compile(r"\b(?:bwrap|ro-nobody|INC-01|PRIZE_READY|t1-apex|t4-sec-open|t3-judge)\b")
        for f in sorted(STAGE_ROOT.rglob("*")):
            if f.is_dir():
                self.assertNotEqual(f.name, "__pycache__")
                continue
            self.assertFalse(f.is_symlink(), msg=f"symlink forbidden in stage: {f}")
            raw = f.read_bytes()
            self.assertNotIn(b"\r", raw, msg=f"CR byte in {f}")
            self.assertNotIn(b"\x00", raw, msg=f"NUL byte in {f}")
            txt = raw.decode("ascii")
            if f.name.startswith("README_V") or f.name == "action.yml" or f.parent == BENCH_DIR:
                self.assertIsNone(jargon_rx.search(txt), msg=f"internal jargon in public file {f.name}")
                v30_mod.assert_opsec_clean(txt, label=f.name)

    def test_11_action_yml_v30_positive_e2e_and_20_adversarial_bash_negatives(self) -> None:
        bash_bin = shutil.which("bash")
        self.assertIsNotNone(bash_bin, msg="bash required")
        script_txt = _extract_action_bash_script(ACTION_YML)
        self.assertNotIn("${{", script_txt, msg="${{ forbidden inside bash run: block")
        self.assertIsNone(re.search(r"\beval\b", script_txt), msg="eval forbidden in action.yml")

        with tempfile.TemporaryDirectory(prefix="v30_action_") as td:
            td_p = pathlib.Path(td)
            sh_p = td_p / "run_action.sh"
            sh_p.write_text(script_txt, encoding="ascii")

            syn = subprocess.run([str(bash_bin), "-n", str(sh_p)], capture_output=True, text=True, check=False)
            self.assertEqual(syn.returncode, 0, msg=f"bash -n failed: {syn.stderr}")

            work_dir = td_p / "workspace"
            work_dir.mkdir(parents=True, exist_ok=True)
            gh_out = td_p / "github_output.txt"
            gh_out.write_text("", encoding="ascii")

            def _run(overrides: Dict[str, str]) -> subprocess.CompletedProcess[str]:
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "VERISUBNET_ACTION_PATH": str(STAGE_ROOT),
                    "VERISUBNET_PYTHON_BIN": sys.executable,
                    "GITHUB_OUTPUT": str(gh_out),
                    "INPUT_MODE": "full-v30",
                    "INPUT_AUDIT_INPUT": "",
                    "INPUT_SCAN_DIR": "",
                    "INPUT_SARIF_OUTPUT": "out_v30.sarif.json",
                    "INPUT_SARIF_VERSION": "auto",
                    "INPUT_PATCH_OUTPUT": "",
                    "INPUT_STRESS_REPORT_OUTPUT": "stress_v26.json",
                    "INPUT_DTAO_REPORT_OUTPUT": "dtao_v27.json",
                    "INPUT_CRV3_REPORT_OUTPUT": "crv3_v27.json",
                    "INPUT_DELTA_REPORT_OUTPUT": "delta_v28.json",
                    "INPUT_V29_REPORT_OUTPUT": "v29_report.json",
                    "INPUT_V30_REPORT_OUTPUT": "v30_report.json",
                    "INPUT_VERIFY_COMMITTED_STRESS": "true",
                    "INPUT_VERIFY_COMMITTED_V27": "true",
                    "INPUT_VERIFY_COMMITTED_V28": "true",
                    "INPUT_VERIFY_COMMITTED_V29": "true",
                    "INPUT_VERIFY_COMMITTED_V30": "true",
                    "INPUT_FAIL_ON": "none",
                    "INPUT_ARTIFACT_URI": "",
                }
                env.update(overrides)
                return subprocess.run(
                    [str(bash_bin), str(sh_p)],
                    cwd=str(work_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            p_full = _run({"INPUT_MODE": "full-v30", "INPUT_FAIL_ON": "none"})
            self.assertEqual(p_full.returncode, 0, msg=f"stdout={p_full.stdout}\nstderr={p_full.stderr}")
            for fn in ("out_v30.sarif.json", "stress_v26.json", "dtao_v27.json", "crv3_v27.json", "delta_v28.json", "v29_report.json", "v30_report.json"):
                self.assertTrue((work_dir / fn).is_file(), msg=f"missing emitted {fn}")
            sdoc = json.loads((work_dir / "out_v30.sarif.json").read_text(encoding="ascii"))
            self.assertEqual(len(sdoc["runs"][0]["tool"]["driver"]["rules"]), 22)
            self.assertEqual(len(sdoc["runs"][0]["results"]), 82)
            v30_out = json.loads((work_dir / "v30_report.json").read_text(encoding="ascii"))
            self.assertTrue(v30_out["ok"])
            self.assertEqual(v30_out["deterministic_core_sha256"], PINNED_V30_CORE_SHA256)
            self.assertIn("v30-report-file=v30_report.json", gh_out.read_text(encoding="ascii"))

            p_v30_crit = _run({"INPUT_MODE": "v30", "INPUT_FAIL_ON": "critical", "INPUT_SARIF_OUTPUT": "gate_v30.sarif.json"})
            self.assertEqual(p_v30_crit.returncode, 1, msg=p_v30_crit.stderr)

            p_gov = _run({"INPUT_MODE": "gov", "INPUT_V30_REPORT_OUTPUT": "only_v30.json"})
            self.assertEqual(p_gov.returncode, 0, msg=p_gov.stderr)
            self.assertTrue((work_dir / "only_v30.json").is_file())

            p_patch = _run({
                "INPUT_MODE": "patch-v30",
                "INPUT_FAIL_ON": "none",
                "INPUT_SARIF_OUTPUT": "subnet_v30.sarif.json",
                "INPUT_PATCH_OUTPUT": "subnet_v30.patch",
            })
            self.assertEqual(p_patch.returncode, 0, msg=p_patch.stderr)
            self.assertEqual(
                hashlib.sha256((work_dir / "subnet_v30.patch").read_bytes()).hexdigest(),
                PINNED_V30_PATCH_SHA256,
            )
            self.assertIn("patch-file=subnet_v30.patch", gh_out.read_text(encoding="ascii"))

            # 20 Adversarial bash negatives -> ALL rc=2, zero command injection, symlink intact
            pwn = td_p / "pwned_v30"
            sym_real = td_p / "keep_v30.txt"
            sym_real.write_text("INTACT_V30\n", encoding="ascii")
            os.symlink(str(sym_real), str(work_dir / "sym_v30.json"))
            os.symlink(str(sym_real), str(work_dir / "sym_v30.patch"))
            t_kag, t_tok, t_sec, t_key, t_env, t_crd, t_pwd = _restricted_tokens()

            neg_cases: List[Tuple[str, Dict[str, str]]] = [
                ("cmd_sub_v30", {"INPUT_MODE": "gov", "INPUT_V30_REPORT_OUTPUT": f"$(touch {pwn}).json"}),
                ("cmd_sub_patch30", {"INPUT_MODE": "patch-v30", "INPUT_PATCH_OUTPUT": f"`touch {pwn}`.patch"}),
                ("cmd_sub_scandir30", {"INPUT_MODE": "patch-v30", "INPUT_SCAN_DIR": f"$(touch {pwn})"}),
                ("invalid_mode", {"INPUT_MODE": "v30;id"}),
                ("invalid_sarif_ver", {"INPUT_SARIF_VERSION": "v31"}),
                ("invalid_verify_v30", {"INPUT_VERIFY_COMMITTED_V30": "yes"}),
                ("invalid_fail_on", {"INPUT_FAIL_ON": "high;id"}),
                ("traversal_v30", {"INPUT_MODE": "gov", "INPUT_V30_REPORT_OUTPUT": "../escape.json"}),
                ("traversal_patch30", {"INPUT_MODE": "patch-v30", "INPUT_PATCH_OUTPUT": "../escape.patch"}),
                ("traversal_scandir30", {"INPUT_MODE": "patch-v30", "INPUT_SCAN_DIR": "../etc"}),
                ("abs_v30", {"INPUT_MODE": "gov", "INPUT_V30_REPORT_OUTPUT": "/tmp/abs_v30.json"}),
                ("abs_patch30", {"INPUT_MODE": "patch-v30", "INPUT_PATCH_OUTPUT": "/tmp/abs_v30.patch"}),
                ("sens_kag", {"INPUT_MODE": "gov", "INPUT_V30_REPORT_OUTPUT": f"{t_kag}_v30.json"}),
                ("sens_tok", {"INPUT_MODE": "gov", "INPUT_V30_REPORT_OUTPUT": f"{t_tok}_v30.json"}),
                ("sens_sec", {"INPUT_MODE": "patch-v30", "INPUT_PATCH_OUTPUT": f"{t_sec}_v30.patch"}),
                ("sens_key", {"INPUT_MODE": "patch-v30", "INPUT_PATCH_OUTPUT": f"{t_key}_v30.patch"}),
                ("sens_env_crd_pwd", {"INPUT_MODE": "v30", "INPUT_SARIF_OUTPUT": f"{t_env}_{t_crd}_{t_pwd}.sarif.json"}),
                ("symlink_v30", {"INPUT_MODE": "gov", "INPUT_V30_REPORT_OUTPUT": "sym_v30.json"}),
                ("symlink_patch30", {"INPUT_MODE": "patch-v30", "INPUT_PATCH_OUTPUT": "sym_v30.patch"}),
                ("newline_v30", {"INPUT_MODE": "gov", "INPUT_V30_REPORT_OUTPUT": "ok.json\nid"}),
                ("v30_bad_audit_input", {"INPUT_MODE": "v30", "INPUT_AUDIT_INPUT": "../../../etc/passwd;id"}),
                ("gov_bad_audit_input", {"INPUT_MODE": "gov", "INPUT_AUDIT_INPUT": "../escape.json"}),
            ]
            self.assertEqual(len(neg_cases), 22)
            for lbl, ov in neg_cases:
                r = _run(ov)
                self.assertEqual(r.returncode, 2, msg=f"case {lbl} returned rc={r.returncode}")
                self.assertFalse(pwn.exists(), msg=f"injection triggered on {lbl}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "INTACT_V30\n")

    def test_12_auditor_cli_adversarial_negatives_and_13_paid_gpu_locks(self) -> None:
        auditor_cli = str(TOOLS_DIR / "verisubnet_v30_gov_slippage_epistula_auditor.py")
        with tempfile.TemporaryDirectory(prefix="v30_aud_neg_") as td:
            td_p = pathlib.Path(td)
            for tok in _restricted_tokens():
                for bad in (td_p / f"out_{tok}.json", td_p / f"dir_{tok}" / "out.json"):
                    rc, _, _ = _call_main(v30_mod, ["--run-bench", "--out-json", str(bad)])
                    self.assertEqual(rc, 2, msg=f"auditor allowed {bad}")
                    self.assertFalse(bad.exists())

            sym_real = td_p / "canary_aud.txt"
            sym_real.write_text("CANARY_AUD_OK\n", encoding="ascii")
            sym_leaf = td_p / "sym_leaf.json"
            os.symlink(str(sym_real), str(sym_leaf))
            real_dir = td_p / "real_dir"
            real_dir.mkdir()
            sym_anc = td_p / "sym_anc"
            os.symlink(str(real_dir), str(sym_anc))
            existing_dir = td_p / "is_a_dir"
            existing_dir.mkdir()

            bad_cases = [
                [],
                ["--run-bench", "--run-bench"],
                ["--run-bench", "--self-test"],
                ["--version", "--out-json", str(td_p / "ok.json")],
                ["--run-bench", "--out-json", str(td_p / ".." / "esc.json")],
                ["--run-bench", "--out-json", str(sym_leaf)],
                ["--run-bench", "--out-json", str(sym_anc / "nested.json")],
                ["--run-bench", "--out-json", str(STAGE_ROOT / "bad_v30.json")],
                ["--run-bench", "--out-json", "/etc/bad_v30.json"],
                ["--run-bench", "--out-json", "/root/bad_v30.json"],
                ["--run-bench", "--out-json", str(existing_dir)],
                ["--unknown-flag"],
            ]
            for argv in bad_cases:
                rc, _, _ = _call_main(v30_mod, argv)
                self.assertEqual(rc, 2, msg=f"expected rc=2 for {argv}, got {rc}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "CANARY_AUD_OK\n")

            paid_vars = _paid_gpu_env_vars()
            self.assertEqual(len(paid_vars), 13)
            for var in paid_vars:
                env = {k: v for k, v in os.environ.items() if k not in paid_vars}
                env[var] = "blocked_v30_test"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", auditor_cli, "--version"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"auditor allowed paid GPU env {var}")

    def test_13_sarif_patch_cli_adversarial_negatives_and_13_paid_gpu_locks(self) -> None:
        sarif_cli = str(TOOLS_DIR / "verisubnet_v30_sarif_and_patch_exporter.py")
        with tempfile.TemporaryDirectory(prefix="v30_sarif_neg_") as td:
            td_p = pathlib.Path(td)
            for tok in _restricted_tokens():
                bad_s = td_p / f"out_{tok}.sarif.json"
                bad_p = td_p / f"out_{tok}.patch"
                rc1, _, _ = _call_main(sarif30_mod, ["--export-finney-sarif", "--out-sarif", str(bad_s)])
                self.assertEqual(rc1, 2, msg=f"sarif allowed {bad_s}")
                rc2, _, _ = _call_main(sarif30_mod, ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(bad_p)])
                self.assertEqual(rc2, 2, msg=f"patch allowed {bad_p}")

            sym_real = td_p / "canary_sarif.txt"
            sym_real.write_text("CANARY_SARIF_OK\n", encoding="ascii")
            sym_s = td_p / "sym.sarif.json"
            sym_p = td_p / "sym.patch"
            os.symlink(str(sym_real), str(sym_s))
            os.symlink(str(sym_real), str(sym_p))
            real_dir = td_p / "real_dir"
            real_dir.mkdir()
            sym_anc = td_p / "sym_anc"
            os.symlink(str(real_dir), str(sym_anc))

            # Symlinked .py inside --scan-dir MUST be rejected fail-closed
            poison_scan = td_p / "poison_scan"
            poison_scan.mkdir()
            os.symlink(str(sym_real), str(poison_scan / "evil_link.py"))

            bad_cases = [
                [],
                ["--validate-sarif", str(COMMITTED_V30_FINNEY_SARIF), "--validate-sarif", str(COMMITTED_V30_FINNEY_SARIF)],
                ["--version", "--out-sarif", str(td_p / "x.json")],
                ["--export-finney-sarif", "--emit-patch", str(td_p / "x.patch")],
                ["--export-finney-sarif", "--out-sarif", str(td_p / ".." / "esc.sarif.json")],
                ["--export-finney-sarif", "--out-sarif", str(sym_s)],
                ["--export-finney-sarif", "--out-sarif", str(sym_anc / "nested.sarif.json")],
                ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(sym_p)],
                ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(STAGE_ROOT / "bad.patch")],
                ["--export-finney-sarif", "--out-sarif", "/etc/bad.sarif.json"],
                ["--scan-dir", "/etc", "--out-sarif", str(td_p / "etc.sarif.json")],
                ["--scan-dir", str(poison_scan), "--out-sarif", str(td_p / "poison.sarif.json")],
                ["--export-finney-sarif", "--artifact-uri", "../../etc/passwd"],
                ["--export-finney-sarif", "--artifact-uri", "/etc/passwd"],
                ["--export-finney-sarif", "--artifact-uri", "ok.json\nbad"],
                ["--unknown-flag"],
            ]
            for argv in bad_cases:
                rc, _, _ = _call_main(sarif30_mod, argv)
                self.assertEqual(rc, 2, msg=f"expected rc=2 for {argv}, got {rc}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "CANARY_SARIF_OK\n")

            paid_vars = _paid_gpu_env_vars()
            for var in paid_vars:
                env = {k: v for k, v in os.environ.items() if k not in paid_vars}
                env[var] = "blocked_v30_sarif_test"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", sarif_cli, "--version"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"sarif CLI allowed paid GPU env {var}")

    def test_14_honest_scope_lock_and_sha256sums_manifest_complete(self) -> None:
        rep = json.loads(COMMITTED_V30_REPORT.read_text(encoding="ascii"))
        disc = rep["honest_scope_disclosure"]
        self.assertEqual(disc["scope"], "LOCAL_SIMULATION_BENCHMARK")
        self.assertFalse(disc["live_mainnet_tao_claimed"])
        self.assertFalse(disc["live_testnet_netuid_registered"])
        self.assertFalse(disc["onchain_extrinsics_broadcast"])
        self.assertEqual(disc["fabricated_tx_hashes"], 0)
        self.assertEqual(disc["paid_gpu_usd"], 0.0)
        self.assertTrue(disc["read_only_finney_snapshot_anchor"])

        self.assertTrue(SHA256SUMS_FILE.is_file(), msg="SHA256SUMS.txt missing")
        lines = [ln for ln in SHA256SUMS_FILE.read_text(encoding="ascii").splitlines() if ln.strip()]
        entries: Dict[str, str] = {}
        ordered_paths: List[str] = []
        for ln in lines:
            m = re.match(r"^([0-9a-f]{64})  ([^\s].*)$", ln)
            if m is None:
                self.fail(f"malformed SHA256SUMS line: {ln!r}")
            digest, rel = m.group(1), m.group(2)
            self.assertNotIn(rel, entries, msg=f"duplicate SHA256SUMS entry: {rel}")
            entries[rel] = digest
            ordered_paths.append(rel)
        self.assertEqual(ordered_paths, sorted(ordered_paths), msg="SHA256SUMS.txt not sorted")
        disk_files = sorted(
            f.relative_to(STAGE_ROOT).as_posix()
            for f in STAGE_ROOT.rglob("*")
            if f.is_file() and f.name != "SHA256SUMS.txt"
        )
        self.assertEqual(ordered_paths, disk_files, msg="SHA256SUMS.txt mismatch vs stage disk files")
        for rel, exp_sha in entries.items():
            actual = hashlib.sha256((STAGE_ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, exp_sha, msg=f"SHA-256 mismatch on {rel}")


if __name__ == "__main__":
    unittest.main()
