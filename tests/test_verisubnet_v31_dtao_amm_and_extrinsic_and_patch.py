#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Comprehensive offline verification suite for VeriSubnet V3.1 (15 tests).

Covers:
1. Deterministic V3.1 report parity, 1-rao tamper rejection, and raw JSON array `[]` -> rc=2.
2. Suite 1 (VS-V31-001) bidirectional dTAO AMM slippage/sandwich invariants (1,024/1,024 x*y=k,
   256/256 sandwiches blocked 3,702,853,980,023 -> 0 rao, 256/256 honest, 4 Finney pools).
3. Suite 2 (VS-V31-002) subnet owner take-rate & emission-burn manipulation + unified [100, 720] tempo.
4. Suite 3 (VS-V31-003) CRv3 weight-reveal epoch drift & salt replay invariants.
5. Suite 4 (VS-V31-004) validator delegation rounding / dust-drain 128-cycle exact 0-rao drift.
6. Suite 5 (VS-V31-005) coldkey-swap / childkey-take privilege escalation invariants.
7. Strict 27-rule Finney Mainnet OASIS SARIF 2.1.0 parity (101 findings = 82 V3.0 + 19 V3.1),
   severity counts (48 CRITICAL, 37 HIGH, 16 MODERATE), tamper & raw JSON array `[]` -> rc=2.
8. Pure-AST static V3.1 --scan-dir + 5/5 SARIF fixes[] + deterministic --emit-patch verified via
   real GNU `patch --dry-run -p1` & `patch -p1`, 5/5 py_compile, runtime calls, and 5 -> 0 rescan.
9. Hardened safe_subnet_v31 fixture (0 FP) + async def / kwonlyargs / unary negative default 5 -> 0.
10. README_V31 exact 27/27 `#### <RULE_ID>` anchors matching SARIF helpUri 1:1 + companion refs.
11. Verbatim 52/52 upstream V2.6..V3.0 file pins, zero overlay collisions, Pure-ASCII LF, AST hygiene.
12. Composite `action.yml` V3.1 positive E2E (`full-v31`, `v31`, `amm-v31`, `patch-v31`, `v3.1`)
    + 24 live adversarial bash negatives (incl. //root, //run, //etc -> rc=2).
13. Adversarial CLI security matrix on V3.1 auditor (incl. //root, ///run, chmod 0o555 parent,
    7/7 restricted tokens, 13/13 paid-GPU env locks -> ALL rc=2, canary intact).
14. Adversarial CLI security matrix on V3.1 SARIF/patch exporter (same full Day-1 matrix +
    symlinked .py in --scan-dir + protected --scan-dir //etc -> ALL rc=2, canary intact).
15. Honest LOCAL_SIMULATION_BENCHMARK lock + complete sorted SHA256SUMS.txt manifest check.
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
FIXTURES_DIR = STAGE_ROOT / "fixtures" / "v31_dtao_amm_and_extrinsic"
VULN_FIXTURE = FIXTURES_DIR / "vulnerable_subnet_v31"
SAFE_FIXTURE = FIXTURES_DIR / "safe_subnet_v31"
ACTION_YML = STAGE_ROOT / "action.yml"
README_V31 = STAGE_ROOT / "README_V31_DTAO_AMM_AND_EXTRINSIC_INVARIANTS.md"
SHA256SUMS_FILE = STAGE_ROOT / "SHA256SUMS.txt"

COMMITTED_T1_SNAP = BENCH_DIR / "finney_block_9803883_live_snapshot.json"
COMMITTED_V28_DELTA = BENCH_DIR / "verisubnet_v28_finney_delta_mev_report.json"
COMMITTED_V29_REPORT = BENCH_DIR / "verisubnet_v29_dtao_crv2_extrinsic_report.json"
COMMITTED_V31_REPORT = BENCH_DIR / "verisubnet_v31_dtao_amm_and_extrinsic_report.json"
COMMITTED_V31_FINNEY_SARIF = BENCH_DIR / "verisubnet_v31_finney_27rule_code_scanning.sarif.json"
COMMITTED_V31_AUTOFIX_SARIF = BENCH_DIR / "verisubnet_v31_subnet_autofix_27rule.sarif.json"
COMMITTED_V31_PATCH = BENCH_DIR / "verisubnet_v31_subnet_autofix.patch"

PINNED_V31_CORE_SHA256 = "0a037261bef086dae2c109e69cd32d907188664500384c7c28a3efa2ada8494c"
PINNED_V31_REPORT_SHA256 = "b0eab32d5356f298a2067d9883f3cacd4ef4e90ca360b7da0bbf65110b52faf4"
PINNED_V31_FINNEY_SARIF_SHA256 = "bcfc0fd67128d9595e34d26763853fce96426a1577e5e3c6ad381e9da9223471"
PINNED_V31_AUTOFIX_SARIF_SHA256 = "937274c1ce1dabd8ca17e85b9042cfe965f7757184cf6e8e606cec95fee4f204"
PINNED_V31_PATCH_SHA256 = "34fed47e60785281add54ec7f227d9929f01f8a585c526b0a64312f4fe251068"

# Exact 52/52 verbatim upstream V2.6..V3.0 files preserved bit-for-bit
VERBATIM_UPSTREAM_52_PINS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "README_V26_STRESS_AND_CI.md": "5521b83bb6cb8578fa750cfae1ba4bbd58c656725abbccf4d0e14197f16a58b7",
    "README_V27_DTAO_CRV3_AND_CI.md": "d7254c6615185de8a541d6bf65456d0d1180c34f7fdbd6692f9f4def1128e80c",
    "README_V28_FINNEY_DELTA_MEV_AND_CI.md": "74e988907ff6a3c3f43a6f37956b9f183dc80d7242ff51b8f9848f7f2178490f",
    "README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md": "a39c4cb73507f00e321958d9b8faf8cb000d05abca2044ac2bd84713c7368243",
    "README_V30_SUBNET_GOV_DTAO_SLIPPAGE_EPISTULA_AND_PATCH_CI.md": "a205f9ca225bc135b0b8db5c0aba0552623a752e29a45f361d5298f0992e9f52",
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
    "benchmarks/verisubnet_v30_finney_22rule_code_scanning.sarif.json": "19b9e540647f64a40f093decc3cbe6b878dbba213195b28c082b4068b5c004cc",
    "benchmarks/verisubnet_v30_gov_slippage_epistula_report.json": "3b84c2fad692fd6462043c078ec132d00b1b474a4c4af2720693fa59ff4ad6d5",
    "benchmarks/verisubnet_v30_subnet_autofix.patch": "5fadec4fb87817f784e9dee36954aeb4e300b662b685d1b924d2c849a01b39be",
    "benchmarks/verisubnet_v30_subnet_autofix_22rule.sarif.json": "85bb1d38d25728bf0c16f8006f7558c8f009002b56d099f8f7e2be06b3aff6ea",
    "fixtures/v29_bittensor_subnet/safe_subnet_dtao_crv2/subnet_amm_guard.py": "2513db885c4e931d5b6ef3e865cbe0fb413328a4a28e18f33a0ec19a91bae857",
    "fixtures/v29_bittensor_subnet/safe_subnet_dtao_crv2/subtensor_extrinsic_client.py": "371a21e2180cfe540db8ed95ebdfe7f89ddbc03ccc427fd07d5b1a9bf373fbd9",
    "fixtures/v29_bittensor_subnet/safe_subnet_dtao_crv2/validator_crv2_weights.py": "9f18e2aa61ec9882bf3f7133787c89cfb078d2590a4e5bedcc6c7149acec7818",
    "fixtures/v29_bittensor_subnet/vulnerable_subnet_dtao_crv2/subnet_amm_guard.py": "5d8c192d3643ab324708e6aceac86fe5904cf275563af1f04f180fe67b59aa0d",
    "fixtures/v29_bittensor_subnet/vulnerable_subnet_dtao_crv2/subtensor_extrinsic_client.py": "e60ce686bd2bb541326b80f9485a697861ec96db0335421399d182f52b8c6527",
    "fixtures/v29_bittensor_subnet/vulnerable_subnet_dtao_crv2/validator_crv2_weights.py": "2657c58272754d705acad93c0bc390273004b8ce60065c1ea82e8ebbfaf2700f",
    "fixtures/v30_subnet_gov_slippage_epistula/safe_subnet_v30/axon_epistula_server.py": "29b05a96267224d3276a910c170e1ed69048b9e9688e0cd4317456caea1db20f",
    "fixtures/v30_subnet_gov_slippage_epistula/safe_subnet_v30/delegate_take_manager.py": "8421a4776596a7ad490d4c046b316fa11bd73b2c6d7baae4c2eea6ba502bbb6b",
    "fixtures/v30_subnet_gov_slippage_epistula/safe_subnet_v30/dtao_staking_router.py": "a6c2f2e6b970d9e507a8c0f77469c64c113676521d302842dc25b126d7498163",
    "fixtures/v30_subnet_gov_slippage_epistula/safe_subnet_v30/governance_admin.py": "ebc6b85e29d58e5704cedfce173e9b3ad054d3984ac2e03f004cb9d3adfdc907",
    "fixtures/v30_subnet_gov_slippage_epistula/vulnerable_subnet_v30/axon_epistula_server.py": "237af3d7fb8b048fda7cbd412ec014b7e37c9b560852886552d577e78a614e36",
    "fixtures/v30_subnet_gov_slippage_epistula/vulnerable_subnet_v30/delegate_take_manager.py": "0b7f9a2053a99e0a1a2df90717ce77a3f39fc17fe682aa2387aaef832c568274",
    "fixtures/v30_subnet_gov_slippage_epistula/vulnerable_subnet_v30/dtao_staking_router.py": "a954596a1ca99350efd39bce2e3db75a301756d9e4f6954f30c23820a69a01fd",
    "fixtures/v30_subnet_gov_slippage_epistula/vulnerable_subnet_v30/governance_admin.py": "fb0492b0d25712b3f71cfb503b5a3e3706af619f0aaf5ee0b5997bc1e48e0e48",
    "tests/test_verisubnet_v26_stress_and_sarif.py": "9281c439c30c7f0d27f0b3fbd560c1335aa79bdc4b63eacbe3f0015fca647350",
    "tests/test_verisubnet_v27_dtao_crv3_and_sarif.py": "aa40ca9c6abbd29ef89e3ec795c04ca6c9251de6bb9d999002822e21f42399ef",
    "tests/test_verisubnet_v28_finney_delta_mev_and_sarif.py": "e2666af0a36c721113deed1c93024f3f337623aa442ee40ead49584ffc14871e",
    "tests/test_verisubnet_v29_dtao_crv2_extrinsic_and_patch.py": "b927e5db182df983f62ad877399c3a21420fb73d70c6aaa1b472e5d9384bb945",
    "tests/test_verisubnet_v30_gov_slippage_epistula_and_patch.py": "388bf17f4fee03d235d84e979450edaf16ad760f4521bcf0e8bd5c394d7f31ad",
    "tools/verisubnet_v26_adversarial_stress_bench.py": "45ea5e5b916900781970ab0b163c643417bcc438c0a8d4b0d2df3b9879340cac",
    "tools/verisubnet_v26_sarif_exporter.py": "e5610f33f535dd6e33e4b5a2dd44311e0bd433728d49add62d4fa18b414873d4",
    "tools/verisubnet_v27_crv3_collusion_detector.py": "7ef89d2ba3cdd13116281a2595fe59dd16aafad8f461a8167659a19747362a43",
    "tools/verisubnet_v27_dtao_amm_auditor.py": "79038edee43afddbe0b42c937c43b6a537eacb4f7fb5fc6901971bc8dabc4988",
    "tools/verisubnet_v27_sarif_exporter.py": "5181545131a5a6c5cbe5e24bbab41485dd3236993aaadf8a9e06a3f257662640",
    "tools/verisubnet_v28_finney_delta_and_mev_replay.py": "24af5e0bfdef335bd14087c0693e388a83d828ac25cde475559765b890723f6e",
    "tools/verisubnet_v28_sarif_exporter.py": "68570f050db8ded984eb5cf75a1e8f3827bf612f21f0876d2fcde49ce40f45a9",
    "tools/verisubnet_v29_dtao_crv2_extrinsic_auditor.py": "dc9943d0ee2041a67ef6e65cd76fc443ce00adfc88898a4d335f81bd8c5f6cdd",
    "tools/verisubnet_v29_sarif_and_patch_exporter.py": "920ecc47bfc419c5d98d43a781f13a854bd91d0ecc809ee1091f475dc4c267e9",
    "tools/verisubnet_v30_gov_slippage_epistula_auditor.py": "87afc2b681cecf1148af6bdba57fdaa301699880ee85e9515e98ea1fb06fb837",
    "tools/verisubnet_v30_sarif_and_patch_exporter.py": "47dd77c281385d5be9241aeead2b56168c86aa690afa0c2c3e9d22b7ebd0439d",
}


def _load_module(mod_name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load module: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


v31_mod = _load_module("verisubnet_v31_auditor_mod", TOOLS_DIR / "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
sarif31_mod = _load_module("verisubnet_v31_sarif_mod", TOOLS_DIR / "verisubnet_v31_sarif_and_patch_exporter.py")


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
    return tuple(v31_mod.BANNED_PAID_GPU_ENV_KEYS)


class TestVeriSubnetV31Suite(unittest.TestCase):
    def test_01_v31_version_selftest_verify_report_tamper_and_raw_array_rc2(self) -> None:
        rc_v, out_v, err_v = _call_main(v31_mod, ["--version"])
        self.assertEqual(rc_v, 0, msg=err_v)
        self.assertEqual(json.loads(out_v)["version"], "3.1.0")

        rc_s, out_s, err_s = _call_main(v31_mod, ["--self-test"])
        self.assertEqual(rc_s, 0, msg=err_s)
        st = json.loads(out_s)
        self.assertTrue(st["ok"])
        self.assertEqual(st["deterministic_core_sha256"], PINNED_V31_CORE_SHA256)

        self.assertEqual(
            hashlib.sha256(COMMITTED_V31_REPORT.read_bytes()).hexdigest(),
            PINNED_V31_REPORT_SHA256,
        )
        rc_vr, out_vr, err_vr = _call_main(v31_mod, ["--verify-report", str(COMMITTED_V31_REPORT)])
        self.assertEqual(rc_vr, 0, msg=err_vr)
        vr = json.loads(out_vr)
        self.assertTrue(vr["ok"])
        self.assertEqual(vr["deterministic_core_sha256"], PINNED_V31_CORE_SHA256)

        with tempfile.TemporaryDirectory(prefix="v31_tamper_") as td:
            tampered_p = pathlib.Path(td) / "tampered_v31.json"
            doc = json.loads(COMMITTED_V31_REPORT.read_text(encoding="ascii"))
            doc["suite_1_dtao_bidirectional_amm"]["unguarded_total_extracted_rao"] += 1
            tampered_p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="ascii")
            rc_t, _, _ = _call_main(v31_mod, ["--verify-report", str(tampered_p)])
            self.assertEqual(rc_t, 2)

            arr_p = pathlib.Path(td) / "raw_array.json"
            arr_p.write_text("[]\n", encoding="ascii")
            rc_a, _, _ = _call_main(v31_mod, ["--verify-report", str(arr_p)])
            self.assertEqual(rc_a, 2)

    def test_02_suite_1_dtao_bidirectional_amm_invariants(self) -> None:
        doc = json.loads(COMMITTED_V31_REPORT.read_text(encoding="ascii"))
        s1 = doc["suite_1_dtao_bidirectional_amm"]
        self.assertEqual(s1["rule_id"], "VS-V31-001")
        self.assertEqual(s1["pools_audited"], 16)
        self.assertEqual(s1["total_swaps_checked"], 1024)
        self.assertEqual(s1["k_monotonic_swaps"], 1024)
        self.assertTrue(s1["k_monotonic_all_passed"])
        self.assertEqual(s1["total_bidirectional_sandwiches"], 256)
        self.assertEqual(s1["guarded_sandwiches_blocked"], 256)
        self.assertEqual(s1["sandwich_block_rate_bps"], 10000)
        self.assertEqual(s1["total_honest_swaps"], 256)
        self.assertEqual(s1["honest_liveness_passed"], 256)
        self.assertEqual(s1["honest_liveness_rate_bps"], 10000)
        self.assertEqual(s1["unguarded_total_extracted_rao"], 3702853980023)
        self.assertEqual(s1["unguarded_total_extracted_tao_str"], "3702.853980023")
        self.assertEqual(s1["guarded_total_extracted_rao"], 0)
        self.assertEqual(s1["bidirectional_exposed_pool_count"], 4)
        self.assertEqual(s1["bidirectional_exposed_netuids"], [13, 18, 21, 61])

    def test_03_suite_2_owner_take_emission_burn_and_unified_tempo_100_720(self) -> None:
        doc = json.loads(COMMITTED_V31_REPORT.read_text(encoding="ascii"))
        s2 = doc["suite_2_owner_take_emission_burn"]
        self.assertEqual(s2["rule_id"], "VS-V31-002")
        self.assertEqual(s2["attack_mutations"], 64)
        self.assertEqual(s2["attacks_blocked"], 64)
        self.assertEqual(s2["attack_block_rate_bps"], 10000)
        self.assertEqual(s2["compliant_mutations"], 16)
        self.assertEqual(s2["compliant_accepted"], 16)
        self.assertEqual(s2["compliant_false_rejects"], 0)
        self.assertEqual(s2["emission_tempos_verified"], 128)
        self.assertEqual(s2["emission_conservation_drift_rao"], 0)
        self.assertEqual(s2["unguarded_silent_burn_drain_rao"], 1600000000000)
        self.assertEqual(s2["guarded_unauthorized_drain_rao"], 0)
        self.assertEqual(s2["finney_tempo_anchor_anomaly_count"], 3)
        self.assertEqual(s2["finney_tempo_anchor_anomaly_netuids"], [1, 18, 19])
        # Unified [100, 720] tempo boundary check
        ok99, r99 = v31_mod.evaluate_owner_emission_policy(1000, 1000, 0, 10, 99)
        self.assertFalse(ok99)
        self.assertIn("TEMPO_OUTSIDE_100_720", r99)
        ok100, _ = v31_mod.evaluate_owner_emission_policy(1000, 1000, 0, 10, 100)
        ok720, _ = v31_mod.evaluate_owner_emission_policy(1000, 1000, 0, 10, 720)
        ok721, r721 = v31_mod.evaluate_owner_emission_policy(1000, 1000, 0, 10, 721)
        self.assertTrue(ok100)
        self.assertTrue(ok720)
        self.assertFalse(ok721)
        self.assertIn("TEMPO_OUTSIDE_100_720", r721)

    def test_04_suite_3_crv3_weight_reveal_epoch_drift_replay(self) -> None:
        doc = json.loads(COMMITTED_V31_REPORT.read_text(encoding="ascii"))
        s3 = doc["suite_3_crv3_epoch_drift_replay"]
        self.assertEqual(s3["rule_id"], "VS-V31-003")
        self.assertEqual(s3["attack_reveals"], 64)
        self.assertEqual(s3["attacks_blocked"], 64)
        self.assertEqual(s3["attack_block_rate_bps"], 10000)
        self.assertEqual(s3["valid_reveals"], 16)
        self.assertEqual(s3["valid_accepted"], 16)
        self.assertEqual(s3["valid_false_rejects"], 0)
        self.assertEqual(
            s3["block_reason_counts"],
            {
                "CRV3_COMMIT_BINDING_MISMATCH": 16,
                "CRV3_EPOCH_WINDOW_DRIFT": 16,
                "CRV3_STALE_OR_REPLAYED_SALT": 16,
                "CRV3_TEMPO_OUTSIDE_100_720": 16,
            },
        )
        self.assertEqual(s3["finney_crv3_tempo_drift_count"], 3)
        self.assertEqual(s3["finney_crv3_tempo_drift_netuids"], [1, 18, 19])

    def test_05_suite_4_delegation_rounding_dust_drain_zero_rao_drift(self) -> None:
        doc = json.loads(COMMITTED_V31_REPORT.read_text(encoding="ascii"))
        s4 = doc["suite_4_delegation_dust_drain"]
        self.assertEqual(s4["rule_id"], "VS-V31-004")
        self.assertEqual(s4["delegation_cycles_replayed"], 128)
        self.assertEqual(s4["total_nominator_distributions"], 2048)
        self.assertEqual(s4["vulnerable_total_dust_drift_rao"], 1026)
        self.assertEqual(s4["guarded_total_dust_drift_rao"], 0)
        self.assertEqual(s4["dust_attacks"], 32)
        self.assertEqual(s4["dust_attacks_blocked"], 32)
        self.assertEqual(s4["dust_attack_block_rate_bps"], 10000)
        self.assertEqual(s4["compliant_delegations"], 16)
        self.assertEqual(s4["compliant_accepted"], 16)
        self.assertEqual(s4["compliant_false_rejects"], 0)
        self.assertEqual(s4["finney_dust_amplified_count"], 4)
        self.assertEqual(s4["finney_dust_amplified_netuids"], [13, 18, 21, 61])

    def test_06_suite_5_coldkey_swap_childkey_take_privilege_escalation(self) -> None:
        doc = json.loads(COMMITTED_V31_REPORT.read_text(encoding="ascii"))
        s5 = doc["suite_5_coldkey_childkey_escalation"]
        self.assertEqual(s5["rule_id"], "VS-V31-005")
        self.assertEqual(s5["attack_escalations"], 64)
        self.assertEqual(s5["attacks_blocked"], 64)
        self.assertEqual(s5["attack_block_rate_bps"], 10000)
        self.assertEqual(s5["compliant_operations"], 16)
        self.assertEqual(s5["compliant_accepted"], 16)
        self.assertEqual(s5["compliant_false_rejects"], 0)
        self.assertEqual(s5["finney_high_impact_coldkey_target_count"], 5)
        self.assertEqual(s5["finney_high_impact_coldkey_target_netuids"], [1, 3, 5, 18, 34])

    def test_07_finney_27rule_sarif_export_validation_severity_tamper_and_raw_array_rc2(self) -> None:
        self.assertEqual(
            hashlib.sha256(COMMITTED_V31_FINNEY_SARIF.read_bytes()).hexdigest(),
            PINNED_V31_FINNEY_SARIF_SHA256,
        )
        with tempfile.TemporaryDirectory(prefix="v31_sarif_") as td:
            out_sarif = pathlib.Path(td) / "regen_finney_27rule.sarif.json"
            rc, out, err = _call_main(
                sarif31_mod,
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
            self.assertEqual(val["rules_count"], 27)
            self.assertEqual(val["results_count"], 101)
            self.assertEqual(val["severity_counts"], {"CRITICAL": 48, "HIGH": 37, "MODERATE": 16, "LOW": 0})
            self.assertEqual(hashlib.sha256(out_sarif.read_bytes()).hexdigest(), PINNED_V31_FINNEY_SARIF_SHA256)

            rc_val, out_val, err_val = _call_main(sarif31_mod, ["--validate-sarif", str(COMMITTED_V31_FINNEY_SARIF)])
            self.assertEqual(rc_val, 0, msg=err_val)
            self.assertEqual(json.loads(out_val)["severity_counts"], {"CRITICAL": 48, "HIGH": 37, "MODERATE": 16, "LOW": 0})

            rc_crit, _, _ = _call_main(
                sarif31_mod, ["--validate-sarif", str(COMMITTED_V31_FINNEY_SARIF), "--fail-on", "critical"]
            )
            self.assertEqual(rc_crit, 1)

            bad_rules = pathlib.Path(td) / "bad_rules.sarif.json"
            doc = json.loads(COMMITTED_V31_FINNEY_SARIF.read_text(encoding="ascii"))
            doc["runs"][0]["tool"]["driver"]["rules"].pop()
            bad_rules.write_text(json.dumps(doc) + "\n", encoding="ascii")
            rc_b1, _, _ = _call_main(sarif31_mod, ["--validate-sarif", str(bad_rules)])
            self.assertEqual(rc_b1, 2)

            bad_fp = pathlib.Path(td) / "bad_fp.sarif.json"
            doc2 = json.loads(COMMITTED_V31_FINNEY_SARIF.read_text(encoding="ascii"))
            doc2["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"] = "invalid"
            bad_fp.write_text(json.dumps(doc2) + "\n", encoding="ascii")
            rc_b2, _, _ = _call_main(sarif31_mod, ["--validate-sarif", str(bad_fp)])
            self.assertEqual(rc_b2, 2)

            raw_arr = pathlib.Path(td) / "raw_array.sarif.json"
            raw_arr.write_text("[]\n", encoding="ascii")
            rc_arr, _, _ = _call_main(sarif31_mod, ["--validate-sarif", str(raw_arr)])
            self.assertEqual(rc_arr, 2)

    def test_08_static_scan_gnu_patch_p1_5_to_0_pycompile_and_runtime_calls(self) -> None:
        patch_bin = shutil.which("patch")
        self.assertIsNotNone(patch_bin, msg="GNU patch binary required")
        self.assertEqual(
            hashlib.sha256(COMMITTED_V31_AUTOFIX_SARIF.read_bytes()).hexdigest(),
            PINNED_V31_AUTOFIX_SARIF_SHA256,
        )
        self.assertEqual(
            hashlib.sha256(COMMITTED_V31_PATCH.read_bytes()).hexdigest(),
            PINNED_V31_PATCH_SHA256,
        )
        with tempfile.TemporaryDirectory(prefix="v31_patch_") as td:
            td_p = pathlib.Path(td)
            work_copy = td_p / "subnet_copy"
            shutil.copytree(VULN_FIXTURE, work_copy)
            out_sarif = td_p / "pre.sarif.json"
            out_patch = td_p / "fix.patch"

            rc_pre, out_pre, err_pre = _call_main(
                sarif31_mod,
                [
                    "--scan-dir", str(work_copy),
                    "--out-sarif", str(out_sarif),
                    "--emit-patch", str(out_patch),
                    "--fail-on", "high",
                ],
            )
            self.assertEqual(rc_pre, 1, msg=err_pre)
            meta = json.loads(out_pre)
            self.assertEqual(meta["total_findings"], 5)
            self.assertEqual(meta["fixes_emitted"], 5)
            self.assertEqual(meta["files_patched"], 5)
            self.assertEqual(meta["patch_hunks"], 5)
            self.assertEqual(
                meta["by_rule"],
                {"VS-V31-001": 1, "VS-V31-002": 1, "VS-V31-003": 1, "VS-V31-004": 1, "VS-V31-005": 1},
            )
            self.assertEqual(hashlib.sha256(out_patch.read_bytes()).hexdigest(), PINNED_V31_PATCH_SHA256)

            p_dry = subprocess.run(
                [str(patch_bin), "--dry-run", "-p1", "-i", str(out_patch)],
                cwd=str(work_copy), capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_dry.returncode, 0, msg=f"dry-run failed: {p_dry.stdout}\n{p_dry.stderr}")

            p_app = subprocess.run(
                [str(patch_bin), "-p1", "-i", str(out_patch)],
                cwd=str(work_copy), capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_app.returncode, 0, msg=f"patch failed: {p_app.stdout}\n{p_app.stderr}")

            for py_f in sorted(work_copy.glob("*.py")):
                py_compile.compile(str(py_f), cfile=str(td_p / (py_f.stem + ".pyc")), doraise=True)

            # Runtime import & execution verification of all 5 patched modules
            m1 = _load_module("v31_patched_m1", work_copy / "alpha_pool_amm.py")
            r1 = m1.execute_dtao_alpha_pool_swap(1, "add_stake", 10_000_000_000, 10_000_000_000_000, 50_000_000_000_000)
            self.assertEqual(r1["min_out_rao"], 1)
            self.assertEqual(r1["max_price_impact_bps"], 150)
            self.assertTrue(r1["enforce_k_invariant"])

            m2 = _load_module("v31_patched_m2", work_copy / "owner_emission_policy.py")
            r2 = m2.apply_owner_take_and_emission_burn(1, 100_000_000_000)
            self.assertEqual(r2["owner_take_bps"], 1000)
            self.assertEqual(r2["emission_burn_bps"], 1000)
            self.assertEqual(r2["notice_tempos"], 10)
            self.assertEqual(r2["tempo_blocks"], 360)

            m3 = _load_module("v31_patched_m3", work_copy / "crv3_weight_reveal.py")
            r3 = m3.process_crv3_weight_reveal(1, 500, 502, "0123456789abcdef")
            self.assertEqual(r3["min_conceal_tempos"], 1)
            self.assertEqual(r3["max_reveal_window_tempos"], 3)
            self.assertTrue(r3["bind_epoch_salt"])
            self.assertTrue(r3["reject_replayed_salt"])
            self.assertEqual(r3["tempo_blocks"], 360)

            m4 = _load_module("v31_patched_m4", work_copy / "delegation_accounting.py")
            r4 = m4.distribute_delegation_rewards([200_000_000, 300_000_000], 1_000_000_000)
            self.assertEqual(r4["min_stake_rao"], 100_000_000)
            self.assertTrue(r4["reconcile_dust_rao"])
            self.assertEqual(r4["max_rounding_drift_rao"], 0)

            m5 = _load_module("v31_patched_m5", work_copy / "coldkey_childkey_admin.py")
            r5 = m5.schedule_coldkey_and_childkey_update(1)
            self.assertEqual(r5["coldkey_swap_cooldown_blocks"], 36000)
            self.assertEqual(r5["childkey_take_bps"], 1800)
            self.assertEqual(r5["childkey_cooldown_blocks"], 7200)
            self.assertEqual(r5["max_childkey_proportion_u16"], 65535)
            self.assertTrue(r5["require_coldkey_swap_multisig"])

            rc_post, out_post, err_post = _call_main(sarif31_mod, ["--scan-dir", str(work_copy), "--fail-on", "low"])
            self.assertEqual(rc_post, 0, msg=err_post)
            self.assertEqual(json.loads(out_post)["total_findings"], 0)

    def test_09_safe_subnet_v31_zero_fp_plus_async_def_and_negative_defaults_5_to_0(self) -> None:
        rc_safe, out_safe, err_safe = _call_main(sarif31_mod, ["--scan-dir", str(SAFE_FIXTURE), "--fail-on", "low"])
        self.assertEqual(rc_safe, 0, msg=err_safe)
        self.assertEqual(json.loads(out_safe)["total_findings"], 0)

        s1 = _load_module("v31_safe_m1", SAFE_FIXTURE / "alpha_pool_amm.py")
        self.assertGreater(s1.execute_dtao_alpha_pool_swap(1, "add_stake", 10_000_000_000, 10_000_000_000_000, 50_000_000_000_000)["out_rao"], 0)
        s4 = _load_module("v31_safe_m4", SAFE_FIXTURE / "delegation_accounting.py")
        self.assertEqual(s4.distribute_delegation_rewards([100_000_007, 200_000_013, 300_000_029], 7_777_777_777)["unreconciled_dust_rao"], 0)

        with tempfile.TemporaryDirectory(prefix="v31_async_neg_") as td:
            neg_dir = pathlib.Path(td) / "neg_sub"
            neg_dir.mkdir()
            (neg_dir / "async_neg_all5.py").write_text(
                "\n".join([
                    "async def f1(*, min_out_rao: int = -1, max_price_impact_bps: int = 100, enforce_k_invariant: bool = True):",
                    "    return min_out_rao",
                    "",
                    "async def f2(*, owner_take_bps: int = -5, emission_burn_bps: int = 500, notice_tempos: int = 10, tempo_blocks: int = 360):",
                    "    return owner_take_bps",
                    "",
                    "async def f3(*, min_conceal_tempos: int = -1, max_reveal_window_tempos: int = 3, bind_epoch_salt: bool = True, reject_replayed_salt: bool = True, tempo_blocks: int = 360):",
                    "    return min_conceal_tempos",
                    "",
                    "async def f4(*, min_stake_rao: int = 100_000_000, reconcile_dust_rao: bool = True, max_rounding_drift_rao: int = -2):",
                    "    return max_rounding_drift_rao",
                    "",
                    "async def f5(*, coldkey_swap_cooldown_blocks: int = 36000, childkey_take_bps: int = -10, childkey_cooldown_blocks: int = 7200, max_childkey_proportion_u16: int = 65535, require_coldkey_swap_multisig: bool = True):",
                    "    return childkey_take_bps",
                    "",
                ]),
                encoding="ascii",
            )
            neg_patch = pathlib.Path(td) / "neg_all5.patch"
            rc_n, out_n, err_n = _call_main(
                sarif31_mod,
                ["--scan-dir", str(neg_dir), "--emit-patch", str(neg_patch), "--fail-on", "none"],
            )
            self.assertEqual(rc_n, 0, msg=err_n)
            self.assertEqual(json.loads(out_n)["total_findings"], 5)
            p_app = subprocess.run(
                ["patch", "-p1", "--batch", "--quiet", "-i", str(neg_patch)],
                cwd=str(neg_dir), capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_app.returncode, 0, msg=p_app.stderr)
            py_compile.compile(str(neg_dir / "async_neg_all5.py"), cfile=str(pathlib.Path(td) / "async_neg_all5.pyc"), doraise=True)
            rc_re, out_re, err_re = _call_main(sarif31_mod, ["--scan-dir", str(neg_dir), "--fail-on", "low"])
            self.assertEqual(rc_re, 0, msg=err_re)
            self.assertEqual(json.loads(out_re)["total_findings"], 0)

    def test_10_readme_v31_exact_27_rule_anchors_matching_sarif_help_uris(self) -> None:
        readme_txt = README_V31.read_text(encoding="ascii")
        rules = sarif31_mod.build_v31_27rule_catalog()
        self.assertEqual(len(rules), 27)
        for rule in rules:
            rid = rule["id"]
            self.assertIn(f"#### {rid}", readme_txt, msg=f"missing README_V31 anchor for {rid}")
            self.assertIn(rule["name"], readme_txt, msg=f"missing README_V31 rule name for {rid}")
            self.assertIn(rule["properties"]["cwe"], readme_txt, msg=f"missing README_V31 CWE for {rid}")
            self.assertTrue(
                rule["helpUri"].endswith(f"README_V31_DTAO_AMM_AND_EXTRINSIC_INVARIANTS.md#{rid.lower()}"),
                msg=f"helpUri mismatch on {rid}: {rule['helpUri']}",
            )
        for req in (
            "LOCAL_SIMULATION_BENCHMARK",
            PINNED_V31_CORE_SHA256,
            "3,702.853980023 TAO",
            "1,026 rao",
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "deck/verisubnet_v28_bittensor_hackathon_deck.pdf",
            "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
        ):
            self.assertIn(req, readme_txt, msg=f"missing required reference in README_V31: {req}")

    def test_11_verbatim_52_upstream_pins_zero_overlay_collisions_and_hygiene(self) -> None:
        for forbidden in (".github", "README.md", "docs", "deck", "media", "scripts"):
            self.assertFalse((STAGE_ROOT / forbidden).exists(), msg=f"forbidden overlay collision: {forbidden}")
        self.assertEqual(len(VERBATIM_UPSTREAM_52_PINS), 52)
        for rel, exp_sha in sorted(VERBATIM_UPSTREAM_52_PINS.items()):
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
                v31_mod.assert_opsec_clean(txt, label=f.name)

    def test_12_action_yml_v31_positive_e2e_and_24_adversarial_bash_negatives(self) -> None:
        bash_bin = shutil.which("bash")
        self.assertIsNotNone(bash_bin, msg="bash required")
        script_txt = _extract_action_bash_script(ACTION_YML)
        self.assertNotIn("${{", script_txt, msg="${{ forbidden inside bash run: block")
        self.assertIsNone(re.search(r"\beval\b", script_txt), msg="eval forbidden in action.yml")

        with tempfile.TemporaryDirectory(prefix="v31_action_") as td:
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
                    "INPUT_MODE": "full-v31",
                    "INPUT_AUDIT_INPUT": "",
                    "INPUT_SCAN_DIR": "",
                    "INPUT_SARIF_OUTPUT": "out_v31.sarif.json",
                    "INPUT_SARIF_VERSION": "auto",
                    "INPUT_PATCH_OUTPUT": "",
                    "INPUT_STRESS_REPORT_OUTPUT": "stress_v26.json",
                    "INPUT_DTAO_REPORT_OUTPUT": "dtao_v27.json",
                    "INPUT_CRV3_REPORT_OUTPUT": "crv3_v27.json",
                    "INPUT_DELTA_REPORT_OUTPUT": "delta_v28.json",
                    "INPUT_V29_REPORT_OUTPUT": "v29_report.json",
                    "INPUT_V30_REPORT_OUTPUT": "v30_report.json",
                    "INPUT_V31_REPORT_OUTPUT": "v31_report.json",
                    "INPUT_VERIFY_COMMITTED_STRESS": "true",
                    "INPUT_VERIFY_COMMITTED_V27": "true",
                    "INPUT_VERIFY_COMMITTED_V28": "true",
                    "INPUT_VERIFY_COMMITTED_V29": "true",
                    "INPUT_VERIFY_COMMITTED_V30": "true",
                    "INPUT_VERIFY_COMMITTED_V31": "true",
                    "INPUT_FAIL_ON": "none",
                    "INPUT_ARTIFACT_URI": "",
                }
                env.update(overrides)
                return subprocess.run(
                    [str(bash_bin), str(sh_p)],
                    cwd=str(work_dir), env=env, capture_output=True, text=True, check=False,
                )

            p_full = _run({"INPUT_MODE": "full-v31", "INPUT_FAIL_ON": "none"})
            self.assertEqual(p_full.returncode, 0, msg=f"stdout={p_full.stdout}\nstderr={p_full.stderr}")
            for fn in ("out_v31.sarif.json", "stress_v26.json", "dtao_v27.json", "crv3_v27.json", "delta_v28.json", "v29_report.json", "v30_report.json", "v31_report.json"):
                self.assertTrue((work_dir / fn).is_file(), msg=f"missing emitted {fn}")
            sdoc = json.loads((work_dir / "out_v31.sarif.json").read_text(encoding="ascii"))
            self.assertEqual(len(sdoc["runs"][0]["tool"]["driver"]["rules"]), 27)
            self.assertEqual(len(sdoc["runs"][0]["results"]), 101)
            v31_out = json.loads((work_dir / "v31_report.json").read_text(encoding="ascii"))
            self.assertTrue(v31_out["ok"])
            self.assertEqual(v31_out["deterministic_core_sha256"], PINNED_V31_CORE_SHA256)
            self.assertIn("v31-report-file=v31_report.json", gh_out.read_text(encoding="ascii"))

            p_v31_crit = _run({"INPUT_MODE": "v31", "INPUT_SARIF_VERSION": "v3.1", "INPUT_FAIL_ON": "critical", "INPUT_SARIF_OUTPUT": "gate_v31.sarif.json"})
            self.assertEqual(p_v31_crit.returncode, 1, msg=p_v31_crit.stderr)

            p_amm = _run({"INPUT_MODE": "amm-v31", "INPUT_V31_REPORT_OUTPUT": "only_v31.json"})
            self.assertEqual(p_amm.returncode, 0, msg=p_amm.stderr)
            self.assertTrue((work_dir / "only_v31.json").is_file())

            p_patch = _run({
                "INPUT_MODE": "patch-v31",
                "INPUT_FAIL_ON": "none",
                "INPUT_SARIF_OUTPUT": "subnet_v31.sarif.json",
                "INPUT_PATCH_OUTPUT": "subnet_v31.patch",
            })
            self.assertEqual(p_patch.returncode, 0, msg=p_patch.stderr)
            self.assertEqual(hashlib.sha256((work_dir / "subnet_v31.patch").read_bytes()).hexdigest(), PINNED_V31_PATCH_SHA256)

            pwn = td_p / "pwned_v31"
            sym_real = td_p / "keep_v31.txt"
            sym_real.write_text("INTACT_V31\n", encoding="ascii")
            os.symlink(str(sym_real), str(work_dir / "sym_v31.json"))
            os.symlink(str(sym_real), str(work_dir / "sym_v31.patch"))
            t_kag, t_tok, t_sec, t_key, t_env, t_crd, t_pwd = _restricted_tokens()

            neg_cases: List[Tuple[str, Dict[str, str]]] = [
                ("cmd_sub_v31", {"INPUT_MODE": "amm-v31", "INPUT_V31_REPORT_OUTPUT": f"$(touch {pwn}).json"}),
                ("cmd_sub_patch31", {"INPUT_MODE": "patch-v31", "INPUT_PATCH_OUTPUT": f"`touch {pwn}`.patch"}),
                ("cmd_sub_scandir31", {"INPUT_MODE": "patch-v31", "INPUT_SCAN_DIR": f"$(touch {pwn})"}),
                ("invalid_mode", {"INPUT_MODE": "v31;id"}),
                ("invalid_sarif_ver", {"INPUT_SARIF_VERSION": "v99"}),
                ("invalid_verify_v31", {"INPUT_VERIFY_COMMITTED_V31": "yes"}),
                ("invalid_fail_on", {"INPUT_FAIL_ON": "high;id"}),
                ("traversal_v31", {"INPUT_MODE": "amm-v31", "INPUT_V31_REPORT_OUTPUT": "../escape.json"}),
                ("traversal_patch31", {"INPUT_MODE": "patch-v31", "INPUT_PATCH_OUTPUT": "../escape.patch"}),
                ("traversal_scandir31", {"INPUT_MODE": "patch-v31", "INPUT_SCAN_DIR": "../etc"}),
                ("abs_v31", {"INPUT_MODE": "amm-v31", "INPUT_V31_REPORT_OUTPUT": "/tmp/abs_v31.json"}),
                ("abs_patch31", {"INPUT_MODE": "patch-v31", "INPUT_PATCH_OUTPUT": "/tmp/abs_v31.patch"}),
                ("sens_kag", {"INPUT_MODE": "amm-v31", "INPUT_V31_REPORT_OUTPUT": f"{t_kag}_v31.json"}),
                ("sens_tok", {"INPUT_MODE": "amm-v31", "INPUT_V31_REPORT_OUTPUT": f"{t_tok}_v31.json"}),
                ("sens_sec", {"INPUT_MODE": "patch-v31", "INPUT_PATCH_OUTPUT": f"{t_sec}_v31.patch"}),
                ("sens_key", {"INPUT_MODE": "patch-v31", "INPUT_PATCH_OUTPUT": f"{t_key}_v31.patch"}),
                ("sens_env_crd_pwd", {"INPUT_MODE": "v31", "INPUT_SARIF_OUTPUT": f"{t_env}_{t_crd}_{t_pwd}.sarif.json"}),
                ("symlink_v31", {"INPUT_MODE": "amm-v31", "INPUT_V31_REPORT_OUTPUT": "sym_v31.json"}),
                ("symlink_patch31", {"INPUT_MODE": "patch-v31", "INPUT_PATCH_OUTPUT": "sym_v31.patch"}),
                ("newline_v31", {"INPUT_MODE": "amm-v31", "INPUT_V31_REPORT_OUTPUT": "ok.json\nid"}),
                ("double_slash_root_input", {"INPUT_MODE": "v31", "INPUT_AUDIT_INPUT": "//root/nope.json"}),
                ("double_slash_run_input", {"INPUT_MODE": "amm-v31", "INPUT_AUDIT_INPUT": "///run/nope.json"}),
                ("double_slash_etc_scan", {"INPUT_MODE": "patch-v31", "INPUT_SCAN_DIR": "//etc"}),
                ("double_slash_root_scan", {"INPUT_MODE": "patch-v31", "INPUT_SCAN_DIR": "///root"}),
            ]
            self.assertEqual(len(neg_cases), 24)
            for lbl, ov in neg_cases:
                r = _run(ov)
                self.assertEqual(r.returncode, 2, msg=f"case {lbl} returned rc={r.returncode}")
                self.assertFalse(pwn.exists(), msg=f"injection triggered on {lbl}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "INTACT_V31\n")

    def test_13_auditor_cli_adversarial_negatives_day1_double_slash_chmod555_and_13_paid_gpu(self) -> None:
        auditor_cli = str(TOOLS_DIR / "verisubnet_v31_dtao_amm_and_extrinsic_auditor.py")
        with tempfile.TemporaryDirectory(prefix="v31_aud_neg_") as td:
            td_p = pathlib.Path(td)
            for tok in _restricted_tokens():
                for bad in (td_p / f"out_{tok}.json", td_p / f"dir_{tok}" / "out.json"):
                    rc, _, _ = _call_main(v31_mod, ["--run-bench", "--out-json", str(bad)])
                    self.assertEqual(rc, 2, msg=f"auditor allowed {bad}")
                    self.assertFalse(bad.exists())

            sym_real = td_p / "canary_aud31.txt"
            sym_real.write_text("CANARY_AUD31_OK\n", encoding="ascii")
            sym_leaf = td_p / "sym_leaf.json"
            os.symlink(str(sym_real), str(sym_leaf))
            real_dir = td_p / "real_dir"
            real_dir.mkdir()
            sym_anc = td_p / "sym_anc"
            os.symlink(str(real_dir), str(sym_anc))
            existing_dir = td_p / "is_a_dir"
            existing_dir.mkdir()

            ro_par = td_p / "ro_parent"
            ro_par.mkdir()
            os.chmod(ro_par, 0o555)
            try:
                bad_cases = [
                    [],
                    ["--run-bench", "--run-bench"],
                    ["--run-bench", "--self-test"],
                    ["--version", "--out-json", str(td_p / "ok.json")],
                    ["--run-bench", "--out-json", str(td_p / ".." / "esc.json")],
                    ["--run-bench", "--out-json", str(sym_leaf)],
                    ["--run-bench", "--out-json", str(sym_anc / "nested.json")],
                    ["--run-bench", "--out-json", str(STAGE_ROOT / "bad_v31.json")],
                    ["--run-bench", "--out-json", "/etc/bad_v31.json"],
                    ["--run-bench", "--out-json", "/root/bad_v31.json"],
                    ["--run-bench", "--out-json", "//root/bad_v31.json"],
                    ["--run-bench", "--out-json", "///run/bad_v31.json"],
                    ["--run-bench", "--out-json", "/run/bad_v31.json"],
                    ["--verify-report", "//root/nope.json"],
                    ["--verify-report", "///run/nope.json"],
                    ["--run-bench", "--out-json", str(existing_dir)],
                    ["--unknown-flag"],
                ]
                if os.geteuid() != 0:
                    bad_cases.append(["--run-bench", "--out-json", str(ro_par / "out.json")])
                    bad_cases.append(["--run-bench", "--out-json", str(ro_par / "new_sub" / "out.json")])
                for argv in bad_cases:
                    rc, _, _ = _call_main(v31_mod, argv)
                    self.assertEqual(rc, 2, msg=f"expected rc=2 for {argv}, got {rc}")
                self.assertEqual(sym_real.read_text(encoding="ascii"), "CANARY_AUD31_OK\n")
            finally:
                os.chmod(ro_par, 0o755)

            paid_vars = _paid_gpu_env_vars()
            self.assertEqual(len(paid_vars), 13)
            for var in paid_vars:
                env = {k: v for k, v in os.environ.items() if k not in paid_vars}
                env[var] = "blocked_v31_test"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", auditor_cli, "--version"],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"auditor allowed paid GPU env {var}")

    def test_14_sarif_patch_cli_adversarial_negatives_day1_double_slash_chmod555_and_13_paid_gpu(self) -> None:
        sarif_cli = str(TOOLS_DIR / "verisubnet_v31_sarif_and_patch_exporter.py")
        with tempfile.TemporaryDirectory(prefix="v31_sarif_neg_") as td:
            td_p = pathlib.Path(td)
            for tok in _restricted_tokens():
                bad_s = td_p / f"out_{tok}.sarif.json"
                bad_p = td_p / f"out_{tok}.patch"
                rc1, _, _ = _call_main(sarif31_mod, ["--export-finney-sarif", "--out-sarif", str(bad_s)])
                self.assertEqual(rc1, 2, msg=f"sarif allowed {bad_s}")
                rc2, _, _ = _call_main(sarif31_mod, ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(bad_p)])
                self.assertEqual(rc2, 2, msg=f"patch allowed {bad_p}")

            sym_real = td_p / "canary_sarif31.txt"
            sym_real.write_text("CANARY_SARIF31_OK\n", encoding="ascii")
            sym_s = td_p / "sym.sarif.json"
            sym_p = td_p / "sym.patch"
            os.symlink(str(sym_real), str(sym_s))
            os.symlink(str(sym_real), str(sym_p))
            real_dir = td_p / "real_dir"
            real_dir.mkdir()
            sym_anc = td_p / "sym_anc"
            os.symlink(str(real_dir), str(sym_anc))
            poison_scan = td_p / "poison_scan"
            poison_scan.mkdir()
            os.symlink(str(sym_real), str(poison_scan / "evil_link.py"))

            ro_par = td_p / "ro_sarif_parent"
            ro_par.mkdir()
            os.chmod(ro_par, 0o555)
            try:
                bad_cases = [
                    [],
                    ["--validate-sarif", str(COMMITTED_V31_FINNEY_SARIF), "--validate-sarif", str(COMMITTED_V31_FINNEY_SARIF)],
                    ["--version", "--out-sarif", str(td_p / "x.json")],
                    ["--export-finney-sarif", "--emit-patch", str(td_p / "x.patch")],
                    ["--export-finney-sarif", "--out-sarif", str(td_p / ".." / "esc.sarif.json")],
                    ["--export-finney-sarif", "--out-sarif", str(sym_s)],
                    ["--export-finney-sarif", "--out-sarif", str(sym_anc / "nested.sarif.json")],
                    ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(sym_p)],
                    ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(STAGE_ROOT / "bad.patch")],
                    ["--export-finney-sarif", "--out-sarif", "/etc/bad.sarif.json"],
                    ["--export-finney-sarif", "--out-sarif", "//root/bad.sarif.json"],
                    ["--export-finney-sarif", "--out-sarif", "///run/bad.sarif.json"],
                    ["--scan-dir", "/etc", "--out-sarif", str(td_p / "etc.sarif.json")],
                    ["--scan-dir", "//etc", "--out-sarif", str(td_p / "etc2.sarif.json")],
                    ["--scan-dir", "//root", "--out-sarif", str(td_p / "root2.sarif.json")],
                    ["--scan-dir", str(poison_scan), "--out-sarif", str(td_p / "poison.sarif.json")],
                    ["--export-finney-sarif", "--artifact-uri", "../../etc/passwd"],
                    ["--export-finney-sarif", "--artifact-uri", "/etc/passwd"],
                    ["--export-finney-sarif", "--artifact-uri", "ok.json\nbad"],
                    ["--unknown-flag"],
                ]
                if os.geteuid() != 0:
                    bad_cases.append(["--export-finney-sarif", "--out-sarif", str(ro_par / "out.sarif.json")])
                    bad_cases.append(["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(ro_par / "sub" / "fix.patch")])
                for argv in bad_cases:
                    rc, _, _ = _call_main(sarif31_mod, argv)
                    self.assertEqual(rc, 2, msg=f"expected rc=2 for {argv}, got {rc}")
                self.assertEqual(sym_real.read_text(encoding="ascii"), "CANARY_SARIF31_OK\n")
            finally:
                os.chmod(ro_par, 0o755)

            paid_vars = _paid_gpu_env_vars()
            for var in paid_vars:
                env = {k: v for k, v in os.environ.items() if k not in paid_vars}
                env[var] = "blocked_v31_sarif_test"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", sarif_cli, "--version"],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"sarif CLI allowed paid GPU env {var}")

    def test_15_honest_scope_lock_and_sha256sums_manifest_complete(self) -> None:
        rep = json.loads(COMMITTED_V31_REPORT.read_text(encoding="ascii"))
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
