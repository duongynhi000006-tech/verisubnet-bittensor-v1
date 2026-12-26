#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Comprehensive offline verification suite for VeriSubnet V3.2 (16 tests).

Covers:
1. Deterministic V3.2 report parity, 1-rao tamper rejection, and raw JSON array `[]` -> rc=2.
2. Suite 1 (VS-V32-001) hotkey/coldkey swap pending-weight & delegation hijack (64/64 blocked, 0 rao).
3. Suite 2 (VS-V32-002) child-hotkey take-rate oscillation & yield drain (64/64 blocked, 0 rao drift).
4. Suite 3 (VS-V32-003) validator-miner self-dealing & Yuma C_j clipping (64/64 blocked, C_j=5500, 0 rao).
5. Suite 4 (VS-V32-004) subnet immunity-period & UID deregistration griefing (64/64 blocked, 0 immune evictions).
6. Suite 5 (VS-V32-005) Root-proportion vs Alpha-pool cross-subnet arbitrage (64/64 blocked, 0 rao insolvency).
7. Strict 32-rule Finney Mainnet OASIS SARIF 2.1.0 parity (122 findings = 101 V3.1 + 21 V3.2),
   severity counts (64 CRITICAL, 42 HIGH, 16 MODERATE), tamper & raw JSON array `[]` -> rc=2.
8. Pure-AST static V3.2 --scan-dir + 5/5 SARIF fixes[] + deterministic --emit-patch verified via
   real GNU `patch --dry-run -p1` & `patch -p1`, 5/5 py_compile, runtime calls, and 5 -> 0 rescan.
9. Strict cross-fixture zero-overlap verification (V3.2 on V2.9/V3.0/V3.1 = 0; V3.1 on V3.2 = 0).
10. Hardened safe_subnet_v32 fixture (0 FP) + async def / kwonlyargs / unary negative default 5 -> 0.
11. README_V32 exact 32/32 `#### <RULE_ID>` anchors matching SARIF helpUri 1:1 + companion refs.
12. Verbatim 70/70 upstream V2.6..V3.1 file pins, zero overlay collisions, Pure-ASCII LF, AST hygiene.
13. Composite `action.yml` V3.2 positive E2E (`full-v32`, `v32`, `inv-v32`, `patch-v32`, `v3.2`)
    + 24 live adversarial bash negatives (incl. //root, ///run, //etc -> rc=2).
14. Adversarial CLI security matrix on V3.2 auditor (incl. //root, ///run, chmod 0o555 parent,
    7/7 restricted tokens, 13/13 paid-GPU env locks -> ALL rc=2, canary intact).
15. Adversarial CLI security matrix on V3.2 SARIF/patch exporter (same full Day-1 matrix +
    symlinked .py in --scan-dir + protected --scan-dir //etc -> ALL rc=2, canary intact).
16. Honest LOCAL_SIMULATION_BENCHMARK lock + complete sorted SHA256SUMS.txt manifest check.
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
FIXTURES_DIR = STAGE_ROOT / "fixtures" / "v32_hotkey_childkey_dereg_arb"
VULN_FIXTURE = FIXTURES_DIR / "vulnerable_subnet_v32"
SAFE_FIXTURE = FIXTURES_DIR / "safe_subnet_v32"
ACTION_YML = STAGE_ROOT / "action.yml"
README_V32 = STAGE_ROOT / "README_V32_HOTKEY_SWAP_CHILDKEY_DEREG_AND_ROOT_ARB.md"
SHA256SUMS_FILE = STAGE_ROOT / "SHA256SUMS.txt"

COMMITTED_T1_SNAP = BENCH_DIR / "finney_block_9803883_live_snapshot.json"
COMMITTED_V28_DELTA = BENCH_DIR / "verisubnet_v28_finney_delta_mev_report.json"
COMMITTED_V29_REPORT = BENCH_DIR / "verisubnet_v29_dtao_crv2_extrinsic_report.json"
COMMITTED_V32_REPORT = BENCH_DIR / "verisubnet_v32_hotkey_childkey_dereg_report.json"
COMMITTED_V32_FINNEY_SARIF = BENCH_DIR / "verisubnet_v32_finney_32rule_code_scanning.sarif.json"
COMMITTED_V32_AUTOFIX_SARIF = BENCH_DIR / "verisubnet_v32_subnet_autofix_32rule.sarif.json"
COMMITTED_V32_PATCH = BENCH_DIR / "verisubnet_v32_subnet_autofix.patch"

PINNED_V32_CORE_SHA256 = "62f84d41cd5312aad3fe53c57f5e3e637be047f8064a1a8293899f5142055601"
PINNED_V32_REPORT_SHA256 = "8f280ba7bf2b992a9264b7190b24f7a84862f328fe7014cb1d53acd60a6ffb2b"
PINNED_V32_FINNEY_SARIF_SHA256 = "35e01046ffbea757aabc47390050ba82a25caa1f61bf4ea4f226a811bb16e1de"
PINNED_V32_AUTOFIX_SARIF_SHA256 = "3624afe5e7e5ce452920757159306dc47faf66a54253499ad93944826d955f70"
PINNED_V32_PATCH_SHA256 = "fa044625fc3b434e89b040c82aa32e9711ea9c598df9fe6a9082ab743a9211a6"

# Exact 70/70 verbatim upstream V2.6..V3.1 files preserved bit-for-bit
VERBATIM_UPSTREAM_70_PINS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "README_V26_STRESS_AND_CI.md": "5521b83bb6cb8578fa750cfae1ba4bbd58c656725abbccf4d0e14197f16a58b7",
    "README_V27_DTAO_CRV3_AND_CI.md": "d7254c6615185de8a541d6bf65456d0d1180c34f7fdbd6692f9f4def1128e80c",
    "README_V28_FINNEY_DELTA_MEV_AND_CI.md": "74e988907ff6a3c3f43a6f37956b9f183dc80d7242ff51b8f9848f7f2178490f",
    "README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md": "a39c4cb73507f00e321958d9b8faf8cb000d05abca2044ac2bd84713c7368243",
    "README_V30_SUBNET_GOV_DTAO_SLIPPAGE_EPISTULA_AND_PATCH_CI.md": "a205f9ca225bc135b0b8db5c0aba0552623a752e29a45f361d5298f0992e9f52",
    "README_V31_DTAO_AMM_AND_EXTRINSIC_INVARIANTS.md": "fb9756a0dba76adda9c2b26e0113d4c1ae511b9037d1b23efd621d219b857520",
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
    "benchmarks/verisubnet_v31_dtao_amm_and_extrinsic_report.json": "b0eab32d5356f298a2067d9883f3cacd4ef4e90ca360b7da0bbf65110b52faf4",
    "benchmarks/verisubnet_v31_finney_27rule_code_scanning.sarif.json": "bcfc0fd67128d9595e34d26763853fce96426a1577e5e3c6ad381e9da9223471",
    "benchmarks/verisubnet_v31_subnet_autofix.patch": "34fed47e60785281add54ec7f227d9929f01f8a585c526b0a64312f4fe251068",
    "benchmarks/verisubnet_v31_subnet_autofix_27rule.sarif.json": "937274c1ce1dabd8ca17e85b9042cfe965f7757184cf6e8e606cec95fee4f204",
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
    "fixtures/v31_dtao_amm_and_extrinsic/safe_subnet_v31/alpha_pool_amm.py": "8c43153dac657e7a3f3b4b4d524540eed41363176746c8e14018723895c20e8a",
    "fixtures/v31_dtao_amm_and_extrinsic/safe_subnet_v31/coldkey_childkey_admin.py": "af4cac6f032436f2dd1621e6a277f01539b6b77e943fdd8b5ea36a20a104323a",
    "fixtures/v31_dtao_amm_and_extrinsic/safe_subnet_v31/crv3_weight_reveal.py": "be5c1e3035a5b622be1753a0030fd105f417be4ae6b307d867fd6b9e5ef49b56",
    "fixtures/v31_dtao_amm_and_extrinsic/safe_subnet_v31/delegation_accounting.py": "9030454b286da73b9bf6f874bb5e2c8e4c0037947d44063c46d38eec3ae6f11b",
    "fixtures/v31_dtao_amm_and_extrinsic/safe_subnet_v31/owner_emission_policy.py": "232cf4fb6e59e3dcec20b86d224c30cde7193519c4a9a674c0e3ef044dc29ff4",
    "fixtures/v31_dtao_amm_and_extrinsic/vulnerable_subnet_v31/alpha_pool_amm.py": "a822c3721c6543d0cbd3aab1d2b703d166f0108152b47950b151eae1d69848b7",
    "fixtures/v31_dtao_amm_and_extrinsic/vulnerable_subnet_v31/coldkey_childkey_admin.py": "e5ca7dc2521918c23da8a6cd05c6c3d418c4a41c8dd9d848cc0315449a406f71",
    "fixtures/v31_dtao_amm_and_extrinsic/vulnerable_subnet_v31/crv3_weight_reveal.py": "d685fd1de7de983cbc0008d9ab58b3ef409ca0c05028267fa6c9e70a98cccec9",
    "fixtures/v31_dtao_amm_and_extrinsic/vulnerable_subnet_v31/delegation_accounting.py": "27efab4f0db84bf4be7f52ebe04727542fb72eae0c0506043be90dc1a6dbfbbc",
    "fixtures/v31_dtao_amm_and_extrinsic/vulnerable_subnet_v31/owner_emission_policy.py": "2d3b2baba0f733f38b0baddcac2981937fc0454471298275a77aa02bde35be18",
    "tests/test_verisubnet_v26_stress_and_sarif.py": "9281c439c30c7f0d27f0b3fbd560c1335aa79bdc4b63eacbe3f0015fca647350",
    "tests/test_verisubnet_v27_dtao_crv3_and_sarif.py": "aa40ca9c6abbd29ef89e3ec795c04ca6c9251de6bb9d999002822e21f42399ef",
    "tests/test_verisubnet_v28_finney_delta_mev_and_sarif.py": "e2666af0a36c721113deed1c93024f3f337623aa442ee40ead49584ffc14871e",
    "tests/test_verisubnet_v29_dtao_crv2_extrinsic_and_patch.py": "b927e5db182df983f62ad877399c3a21420fb73d70c6aaa1b472e5d9384bb945",
    "tests/test_verisubnet_v30_gov_slippage_epistula_and_patch.py": "388bf17f4fee03d235d84e979450edaf16ad760f4521bcf0e8bd5c394d7f31ad",
    "tests/test_verisubnet_v31_dtao_amm_and_extrinsic_and_patch.py": "04fc4263e5ecdb7258ec70cf56a24810586ca53584ceb9b651ce25caf630804e",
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
    "tools/verisubnet_v31_dtao_amm_and_extrinsic_auditor.py": "6b006c5c4f4d1ee5d5ee2a99e782f06b14a9c7289e71c8e6a727f744c9fb7189",
    "tools/verisubnet_v31_sarif_and_patch_exporter.py": "33ed6dfb3d232ae9bb814fa2d3e527236f6b26691cc3e9f7225b4c557e916d23",
}


def _load_module(mod_name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load module: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


v32_mod = _load_module("verisubnet_v32_auditor_mod", TOOLS_DIR / "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
sarif32_mod = _load_module("verisubnet_v32_sarif_mod", TOOLS_DIR / "verisubnet_v32_sarif_and_patch_exporter.py")
sarif31_mod = _load_module("verisubnet_v31_sarif_for_v32_test", TOOLS_DIR / "verisubnet_v31_sarif_and_patch_exporter.py")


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
    return tuple(v32_mod.BANNED_PAID_GPU_ENV_KEYS)


class TestVeriSubnetV32Suite(unittest.TestCase):
    def test_01_v32_version_selftest_verify_report_tamper_and_raw_array_rc2(self) -> None:
        rc_v, out_v, err_v = _call_main(v32_mod, ["--version"])
        self.assertEqual(rc_v, 0, msg=err_v)
        self.assertEqual(json.loads(out_v)["version"], "3.2.0")

        rc_s, out_s, err_s = _call_main(v32_mod, ["--self-test"])
        self.assertEqual(rc_s, 0, msg=err_s)
        st = json.loads(out_s)
        self.assertTrue(st["ok"])
        self.assertEqual(st["deterministic_core_sha256"], PINNED_V32_CORE_SHA256)

        self.assertEqual(
            hashlib.sha256(COMMITTED_V32_REPORT.read_bytes()).hexdigest(),
            PINNED_V32_REPORT_SHA256,
        )
        rc_vr, out_vr, err_vr = _call_main(v32_mod, ["--verify-report", str(COMMITTED_V32_REPORT)])
        self.assertEqual(rc_vr, 0, msg=err_vr)
        vr = json.loads(out_vr)
        self.assertTrue(vr["ok"])
        self.assertEqual(vr["deterministic_core_sha256"], PINNED_V32_CORE_SHA256)

        with tempfile.TemporaryDirectory(prefix="v32_tamper_") as td:
            tampered_p = pathlib.Path(td) / "tampered_v32.json"
            doc = json.loads(COMMITTED_V32_REPORT.read_text(encoding="ascii"))
            doc["suite_1_hotkey_swap_hijack"]["unguarded_unauthorized_transfer_rao"] += 1
            tampered_p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="ascii")
            rc_t, _, _ = _call_main(v32_mod, ["--verify-report", str(tampered_p)])
            self.assertEqual(rc_t, 2)

            arr_p = pathlib.Path(td) / "raw_array.json"
            arr_p.write_text("[]\n", encoding="ascii")
            rc_a, _, _ = _call_main(v32_mod, ["--verify-report", str(arr_p)])
            self.assertEqual(rc_a, 2)

    def test_02_suite_1_hotkey_coldkey_swap_hijack_zero_rao(self) -> None:
        doc = json.loads(COMMITTED_V32_REPORT.read_text(encoding="ascii"))
        s1 = doc["suite_1_hotkey_swap_hijack"]
        self.assertEqual(s1["rule_id"], "VS-V32-001")
        self.assertEqual(s1["attack_swaps"], 64)
        self.assertEqual(s1["attacks_blocked"], 64)
        self.assertEqual(s1["attack_block_rate_bps"], 10000)
        self.assertEqual(s1["compliant_swaps"], 16)
        self.assertEqual(s1["compliant_accepted"], 16)
        self.assertEqual(s1["compliant_false_rejects"], 0)
        self.assertEqual(s1["unguarded_unauthorized_transfer_rao"], 3003000113457)
        self.assertEqual(s1["unguarded_unauthorized_transfer_tao_str"], "3003.000113457")
        self.assertEqual(s1["guarded_unauthorized_transfer_rao"], 0)
        self.assertEqual(s1["finney_swap_hijack_exposed_count"], 5)
        self.assertEqual(s1["finney_swap_hijack_exposed_netuids"], [1, 4, 18, 21, 34])

    def test_03_suite_2_child_hotkey_take_oscillation_zero_rao_drift(self) -> None:
        doc = json.loads(COMMITTED_V32_REPORT.read_text(encoding="ascii"))
        s2 = doc["suite_2_childkey_take_oscillation"]
        self.assertEqual(s2["rule_id"], "VS-V32-002")
        self.assertEqual(s2["attack_schedules"], 64)
        self.assertEqual(s2["attacks_blocked"], 64)
        self.assertEqual(s2["attack_block_rate_bps"], 10000)
        self.assertEqual(s2["compliant_schedules"], 16)
        self.assertEqual(s2["compliant_accepted"], 16)
        self.assertEqual(s2["compliant_false_rejects"], 0)
        self.assertEqual(s2["unguarded_excess_take_rao"], 640000000000)
        self.assertEqual(s2["unguarded_excess_take_tao_str"], "640.000000000")
        self.assertEqual(s2["guarded_excess_take_rao"], 0)
        self.assertEqual(s2["yield_tempos_verified"], 128)
        self.assertEqual(s2["yield_conservation_drift_rao"], 0)
        self.assertEqual(s2["finney_childkey_osc_exposed_count"], 4)
        self.assertEqual(s2["finney_childkey_osc_exposed_netuids"], [3, 5, 18, 34])

    def test_04_suite_3_validator_miner_self_dealing_yuma_clipping(self) -> None:
        doc = json.loads(COMMITTED_V32_REPORT.read_text(encoding="ascii"))
        s3 = doc["suite_3_yuma_self_dealing_clipping"]
        self.assertEqual(s3["rule_id"], "VS-V32-003")
        self.assertEqual(s3["yuma_consensus_clip_u16"], 5500)
        self.assertEqual(s3["attack_epochs"], 64)
        self.assertEqual(s3["attacks_blocked"], 64)
        self.assertEqual(s3["attack_block_rate_bps"], 10000)
        self.assertEqual(s3["compliant_epochs"], 16)
        self.assertEqual(s3["compliant_accepted"], 16)
        self.assertEqual(s3["compliant_false_rejects"], 0)
        self.assertEqual(s3["unguarded_clique_drain_rao"], 960261234448)
        self.assertEqual(s3["unguarded_clique_drain_tao_str"], "960.261234448")
        self.assertEqual(s3["guarded_clique_drain_rao"], 0)
        self.assertEqual(s3["epoch_conservation_drift_rao"], 0)
        self.assertEqual(s3["finney_clique_clip_exposed_count"], 4)
        self.assertEqual(s3["finney_clique_clip_exposed_netuids"], [1, 3, 18, 34])

    def test_05_suite_4_subnet_immunity_and_uid_deregistration_griefing(self) -> None:
        doc = json.loads(COMMITTED_V32_REPORT.read_text(encoding="ascii"))
        s4 = doc["suite_4_uid_deregistration_griefing"]
        self.assertEqual(s4["rule_id"], "VS-V32-004")
        self.assertEqual(s4["attack_deregistrations"], 64)
        self.assertEqual(s4["attacks_blocked"], 64)
        self.assertEqual(s4["attack_block_rate_bps"], 10000)
        self.assertEqual(s4["immune_evictions_guarded"], 0)
        self.assertEqual(s4["compliant_deregistrations"], 16)
        self.assertEqual(s4["compliant_accepted"], 16)
        self.assertEqual(s4["compliant_false_rejects"], 0)
        self.assertEqual(s4["burn_intervals_verified"], 128)
        self.assertEqual(s4["burn_accounting_drift_rao"], 0)
        self.assertEqual(s4["finney_dereg_griefing_exposed_count"], 5)
        self.assertEqual(s4["finney_dereg_griefing_exposed_netuids"], [3, 18, 19, 21, 34])

    def test_06_suite_5_root_proportion_vs_alpha_pool_cross_subnet_arb(self) -> None:
        doc = json.loads(COMMITTED_V32_REPORT.read_text(encoding="ascii"))
        s5 = doc["suite_5_root_alpha_cross_subnet_arb"]
        self.assertEqual(s5["rule_id"], "VS-V32-005")
        self.assertEqual(s5["finney_tao_weight_bps"], 1800)
        self.assertEqual(s5["pools_audited"], 16)
        self.assertEqual(s5["k_swaps_checked"], 48)
        self.assertEqual(s5["k_swaps_passed"], 48)
        self.assertTrue(s5["k_monotonic_all_passed"])
        self.assertEqual(s5["attack_arbitrages"], 64)
        self.assertEqual(s5["attacks_blocked"], 64)
        self.assertEqual(s5["attack_block_rate_bps"], 10000)
        self.assertEqual(s5["compliant_rebalances"], 16)
        self.assertEqual(s5["compliant_accepted"], 16)
        self.assertEqual(s5["compliant_false_rejects"], 0)
        self.assertEqual(s5["unguarded_arb_drain_rao"], 37072353194113)
        self.assertEqual(s5["unguarded_arb_drain_tao_str"], "37072.353194113")
        self.assertEqual(s5["guarded_arb_drain_rao"], 0)
        self.assertEqual(s5["guarded_pool_insolvency_rao"], 0)
        self.assertEqual(s5["finney_root_arb_exposed_count"], 3)
        self.assertEqual(s5["finney_root_arb_exposed_netuids"], [13, 21, 61])

    def test_07_finney_32rule_sarif_export_validation_severity_tamper_and_raw_array_rc2(self) -> None:
        self.assertEqual(
            hashlib.sha256(COMMITTED_V32_FINNEY_SARIF.read_bytes()).hexdigest(),
            PINNED_V32_FINNEY_SARIF_SHA256,
        )
        with tempfile.TemporaryDirectory(prefix="v32_sarif_") as td:
            out_sarif = pathlib.Path(td) / "regen_finney_32rule.sarif.json"
            rc, out, err = _call_main(
                sarif32_mod,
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
            self.assertEqual(val["rules_count"], 32)
            self.assertEqual(val["results_count"], 122)
            self.assertEqual(val["severity_counts"], {"CRITICAL": 64, "HIGH": 42, "MODERATE": 16, "LOW": 0})
            self.assertEqual(hashlib.sha256(out_sarif.read_bytes()).hexdigest(), PINNED_V32_FINNEY_SARIF_SHA256)

            rc_val, out_val, err_val = _call_main(sarif32_mod, ["--validate-sarif", str(COMMITTED_V32_FINNEY_SARIF)])
            self.assertEqual(rc_val, 0, msg=err_val)
            self.assertEqual(json.loads(out_val)["severity_counts"], {"CRITICAL": 64, "HIGH": 42, "MODERATE": 16, "LOW": 0})

            rc_crit, _, _ = _call_main(
                sarif32_mod, ["--validate-sarif", str(COMMITTED_V32_FINNEY_SARIF), "--fail-on", "critical"]
            )
            self.assertEqual(rc_crit, 1)

            bad_rules = pathlib.Path(td) / "bad_rules.sarif.json"
            doc = json.loads(COMMITTED_V32_FINNEY_SARIF.read_text(encoding="ascii"))
            doc["runs"][0]["tool"]["driver"]["rules"].pop()
            bad_rules.write_text(json.dumps(doc) + "\n", encoding="ascii")
            rc_b1, _, _ = _call_main(sarif32_mod, ["--validate-sarif", str(bad_rules)])
            self.assertEqual(rc_b1, 2)

            bad_fp = pathlib.Path(td) / "bad_fp.sarif.json"
            doc2 = json.loads(COMMITTED_V32_FINNEY_SARIF.read_text(encoding="ascii"))
            doc2["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"] = "invalid"
            bad_fp.write_text(json.dumps(doc2) + "\n", encoding="ascii")
            rc_b2, _, _ = _call_main(sarif32_mod, ["--validate-sarif", str(bad_fp)])
            self.assertEqual(rc_b2, 2)

            raw_arr = pathlib.Path(td) / "raw_array.sarif.json"
            raw_arr.write_text("[]\n", encoding="ascii")
            rc_arr, _, _ = _call_main(sarif32_mod, ["--validate-sarif", str(raw_arr)])
            self.assertEqual(rc_arr, 2)

    def test_08_static_scan_gnu_patch_p1_5_to_0_pycompile_and_runtime_calls(self) -> None:
        patch_bin = shutil.which("patch")
        self.assertIsNotNone(patch_bin, msg="GNU patch binary required")
        self.assertEqual(
            hashlib.sha256(COMMITTED_V32_AUTOFIX_SARIF.read_bytes()).hexdigest(),
            PINNED_V32_AUTOFIX_SARIF_SHA256,
        )
        self.assertEqual(
            hashlib.sha256(COMMITTED_V32_PATCH.read_bytes()).hexdigest(),
            PINNED_V32_PATCH_SHA256,
        )
        with tempfile.TemporaryDirectory(prefix="v32_patch_") as td:
            td_p = pathlib.Path(td)
            work_copy = td_p / "subnet_copy"
            shutil.copytree(VULN_FIXTURE, work_copy)
            out_sarif = td_p / "pre.sarif.json"
            out_patch = td_p / "fix.patch"

            rc_pre, out_pre, err_pre = _call_main(
                sarif32_mod,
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
                {"VS-V32-001": 1, "VS-V32-002": 1, "VS-V32-003": 1, "VS-V32-004": 1, "VS-V32-005": 1},
            )
            self.assertEqual(hashlib.sha256(out_patch.read_bytes()).hexdigest(), PINNED_V32_PATCH_SHA256)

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
            m1 = _load_module("v32_patched_m1", work_copy / "hotkey_swap_guard.py")
            r1 = m1.execute_hotkey_coldkey_swap(1, 50_000_000_000)
            self.assertEqual(r1["carried_pending_emission_rao"], 0)
            self.assertTrue(r1["flush_pending_weights_on_swap"])
            self.assertTrue(r1["invalidate_pending_commits"])
            self.assertTrue(r1["freeze_delegation_on_swap"])
            self.assertTrue(r1["require_dest_ownership_proof"])
            self.assertEqual(r1["swap_epoch_barrier_tempos"], 2)

            m2 = _load_module("v32_patched_m2", work_copy / "childkey_take_scheduler.py")
            r2 = m2.schedule_child_hotkey_take_rate(1, 100_000_000_000)
            self.assertTrue(r2["snapshot_take_at_epoch_start"])
            self.assertEqual(r2["max_child_take_step_bps"], 100)
            self.assertEqual(r2["min_take_lock_tempos"], 20)
            self.assertEqual(r2["upward_take_delay_tempos"], 10)
            self.assertTrue(r2["enforce_combined_take_cap"])

            m3 = _load_module("v32_patched_m3", work_copy / "yuma_self_dealing_clipper.py")
            r3 = m3.compute_yuma_clipped_weights(1, [4000, 5000, 65535], 5500)
            self.assertEqual(r3["clipped_weight_sum"], 4000 + 5000 + 5500)
            self.assertTrue(r3["ban_same_coldkey_self_weight"])
            self.assertTrue(r3["enforce_yuma_consensus_clip"])
            self.assertEqual(r3["yuma_kappa_u16"], 32768)
            self.assertEqual(r3["max_clique_weight_share_bps"], 2500)
            self.assertTrue(r3["enable_bond_ema_penalty"])

            m4 = _load_module("v32_patched_m4", work_copy / "uid_immunity_dereg_guard.py")
            r4 = m4.process_uid_registration_and_prune(1, 200_000_000)
            self.assertTrue(r4["respect_immunity_on_prune"])
            self.assertTrue(r4["prune_strictly_lowest_non_immune"])
            self.assertEqual(r4["min_recycle_burn_rao"], 100_000_000)
            self.assertEqual(r4["max_regs_per_block"], 1)
            self.assertTrue(r4["enable_burn_difficulty_adjustment"])

            m5 = _load_module("v32_patched_m5", work_copy / "root_alpha_emission_router.py")
            r5 = m5.route_cross_subnet_emission_swap(1, 10_000_000_000_000)
            self.assertTrue(r5["reserve_above_floor"])
            self.assertTrue(r5["use_ema_price_for_emission"])
            self.assertEqual(r5["max_cross_subnet_slippage_bps"], 150)
            self.assertEqual(r5["min_pool_reserve_floor_rao"], 1_000_000_000_000)
            self.assertEqual(r5["root_tao_weight_bps"], 1800)
            self.assertEqual(r5["max_subnet_emission_share_bps"], 2500)

            rc_post, out_post, err_post = _call_main(sarif32_mod, ["--scan-dir", str(work_copy), "--fail-on", "low"])
            self.assertEqual(rc_post, 0, msg=err_post)
            self.assertEqual(json.loads(out_post)["total_findings"], 0)

    def test_09_strict_cross_fixture_zero_overlap_vs_v29_v30_v31(self) -> None:
        for rel in (
            "fixtures/v29_bittensor_subnet/vulnerable_subnet_dtao_crv2",
            "fixtures/v30_subnet_gov_slippage_epistula/vulnerable_subnet_v30",
            "fixtures/v31_dtao_amm_and_extrinsic/vulnerable_subnet_v31",
        ):
            rc, out, err = _call_main(sarif32_mod, ["--scan-dir", str(STAGE_ROOT / rel), "--fail-on", "low"])
            self.assertEqual(rc, 0, msg=f"unexpected V3.2 overlap on {rel}: {err}")
            self.assertEqual(json.loads(out)["total_findings"], 0, msg=f"V3.2 overlapped {rel}")

        rc31, out31, err31 = _call_main(sarif31_mod, ["--scan-dir", str(VULN_FIXTURE), "--fail-on", "low"])
        self.assertEqual(rc31, 0, msg=f"unexpected V3.1 overlap on V3.2 fixture: {err31}")
        self.assertEqual(json.loads(out31)["total_findings"], 0)

    def test_10_safe_subnet_v32_zero_fp_plus_async_def_and_negative_defaults_5_to_0(self) -> None:
        rc_safe, out_safe, err_safe = _call_main(sarif32_mod, ["--scan-dir", str(SAFE_FIXTURE), "--fail-on", "low"])
        self.assertEqual(rc_safe, 0, msg=err_safe)
        self.assertEqual(json.loads(out_safe)["total_findings"], 0)

        s1 = _load_module("v32_safe_m1", SAFE_FIXTURE / "hotkey_swap_guard.py")
        self.assertEqual(s1.execute_hotkey_coldkey_swap(1, 50_000_000_000)["carried_pending_emission_rao"], 0)
        s5 = _load_module("v32_safe_m5", SAFE_FIXTURE / "root_alpha_emission_router.py")
        self.assertTrue(s5.route_cross_subnet_emission_swap(1, 5_000_000_000_000)["reserve_above_floor"])

        with tempfile.TemporaryDirectory(prefix="v32_async_neg_") as td:
            neg_dir = pathlib.Path(td) / "neg_sub"
            neg_dir.mkdir()
            (neg_dir / "async_neg_all5.py").write_text(
                "\n".join([
                    "async def f1(*, flush_pending_weights_on_swap: bool = True, invalidate_pending_commits: bool = True, freeze_delegation_on_swap: bool = True, require_dest_ownership_proof: bool = True, swap_epoch_barrier_tempos: int = -1):",
                    "    return swap_epoch_barrier_tempos",
                    "",
                    "async def f2(*, snapshot_take_at_epoch_start: bool = True, max_child_take_step_bps: int = -5, min_take_lock_tempos: int = 20, upward_take_delay_tempos: int = 10, enforce_combined_take_cap: bool = True):",
                    "    return max_child_take_step_bps",
                    "",
                    "async def f3(*, ban_same_coldkey_self_weight: bool = True, enforce_yuma_consensus_clip: bool = True, yuma_kappa_u16: int = -1, max_clique_weight_share_bps: int = 2500, enable_bond_ema_penalty: bool = True):",
                    "    return yuma_kappa_u16",
                    "",
                    "async def f4(*, respect_immunity_on_prune: bool = True, prune_strictly_lowest_non_immune: bool = True, min_recycle_burn_rao: int = -100, max_regs_per_block: int = 1, enable_burn_difficulty_adjustment: bool = True):",
                    "    return min_recycle_burn_rao",
                    "",
                    "async def f5(*, use_ema_price_for_emission: bool = True, max_cross_subnet_slippage_bps: int = 150, min_pool_reserve_floor_rao: int = -1, root_tao_weight_bps: int = 1800, max_subnet_emission_share_bps: int = 2500):",
                    "    return min_pool_reserve_floor_rao",
                    "",
                ]),
                encoding="ascii",
            )
            neg_patch = pathlib.Path(td) / "neg_all5.patch"
            rc_n, out_n, err_n = _call_main(
                sarif32_mod,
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
            rc_re, out_re, err_re = _call_main(sarif32_mod, ["--scan-dir", str(neg_dir), "--fail-on", "low"])
            self.assertEqual(rc_re, 0, msg=err_re)
            self.assertEqual(json.loads(out_re)["total_findings"], 0)

    def test_11_readme_v32_exact_32_rule_anchors_matching_sarif_help_uris(self) -> None:
        readme_txt = README_V32.read_text(encoding="ascii")
        rules = sarif32_mod.build_v32_32rule_catalog()
        self.assertEqual(len(rules), 32)
        for rule in rules:
            rid = rule["id"]
            self.assertIn(f"#### {rid}", readme_txt, msg=f"missing README_V32 anchor for {rid}")
            self.assertIn(rule["name"], readme_txt, msg=f"missing README_V32 rule name for {rid}")
            self.assertIn(rule["properties"]["cwe"], readme_txt, msg=f"missing README_V32 CWE for {rid}")
            self.assertTrue(
                rule["helpUri"].endswith(f"README_V32_HOTKEY_SWAP_CHILDKEY_DEREG_AND_ROOT_ARB.md#{rid.lower()}"),
                msg=f"helpUri mismatch on {rid}: {rule['helpUri']}",
            )
        for req in (
            "LOCAL_SIMULATION_BENCHMARK",
            PINNED_V32_CORE_SHA256,
            "3,003.000113457 TAO",
            "640.000000000 TAO",
            "960.261234448 TAO",
            "37,072.353194113 TAO",
            "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
        ):
            self.assertIn(req, readme_txt, msg=f"missing required reference in README_V32: {req}")

    def test_12_verbatim_70_upstream_pins_zero_overlay_collisions_and_hygiene(self) -> None:
        for forbidden in (".github", "README.md", "docs", "deck", "media", "scripts"):
            self.assertFalse((STAGE_ROOT / forbidden).exists(), msg=f"forbidden overlay collision: {forbidden}")
        self.assertEqual(len(VERBATIM_UPSTREAM_70_PINS), 70)
        for rel, exp_sha in sorted(VERBATIM_UPSTREAM_70_PINS.items()):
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
                v32_mod.assert_opsec_clean(txt, label=f.name)

    def test_13_action_yml_v32_positive_e2e_and_24_adversarial_bash_negatives(self) -> None:
        bash_bin = shutil.which("bash")
        self.assertIsNotNone(bash_bin, msg="bash required")
        script_txt = _extract_action_bash_script(ACTION_YML)
        self.assertNotIn("${{", script_txt, msg="${{ forbidden inside bash run: block")
        self.assertIsNone(re.search(r"\beval\b", script_txt), msg="eval forbidden in action.yml")

        with tempfile.TemporaryDirectory(prefix="v32_action_") as td:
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
                    "INPUT_MODE": "full-v32",
                    "INPUT_AUDIT_INPUT": "",
                    "INPUT_SCAN_DIR": "",
                    "INPUT_SARIF_OUTPUT": "out_v32.sarif.json",
                    "INPUT_SARIF_VERSION": "auto",
                    "INPUT_PATCH_OUTPUT": "",
                    "INPUT_STRESS_REPORT_OUTPUT": "stress_v26.json",
                    "INPUT_DTAO_REPORT_OUTPUT": "dtao_v27.json",
                    "INPUT_CRV3_REPORT_OUTPUT": "crv3_v27.json",
                    "INPUT_DELTA_REPORT_OUTPUT": "delta_v28.json",
                    "INPUT_V29_REPORT_OUTPUT": "v29_report.json",
                    "INPUT_V30_REPORT_OUTPUT": "v30_report.json",
                    "INPUT_V31_REPORT_OUTPUT": "v31_report.json",
                    "INPUT_V32_REPORT_OUTPUT": "v32_report.json",
                    "INPUT_VERIFY_COMMITTED_STRESS": "true",
                    "INPUT_VERIFY_COMMITTED_V27": "true",
                    "INPUT_VERIFY_COMMITTED_V28": "true",
                    "INPUT_VERIFY_COMMITTED_V29": "true",
                    "INPUT_VERIFY_COMMITTED_V30": "true",
                    "INPUT_VERIFY_COMMITTED_V31": "true",
                    "INPUT_VERIFY_COMMITTED_V32": "true",
                    "INPUT_FAIL_ON": "none",
                    "INPUT_ARTIFACT_URI": "",
                }
                env.update(overrides)
                return subprocess.run(
                    [str(bash_bin), str(sh_p)],
                    cwd=str(work_dir), env=env, capture_output=True, text=True, check=False,
                )

            p_full = _run({"INPUT_MODE": "full-v32", "INPUT_FAIL_ON": "none"})
            self.assertEqual(p_full.returncode, 0, msg=f"stdout={p_full.stdout}\nstderr={p_full.stderr}")
            for fn in (
                "out_v32.sarif.json", "stress_v26.json", "dtao_v27.json", "crv3_v27.json",
                "delta_v28.json", "v29_report.json", "v30_report.json", "v31_report.json", "v32_report.json",
            ):
                self.assertTrue((work_dir / fn).is_file(), msg=f"missing emitted {fn}")
            sdoc = json.loads((work_dir / "out_v32.sarif.json").read_text(encoding="ascii"))
            self.assertEqual(len(sdoc["runs"][0]["tool"]["driver"]["rules"]), 32)
            self.assertEqual(len(sdoc["runs"][0]["results"]), 122)
            v32_out = json.loads((work_dir / "v32_report.json").read_text(encoding="ascii"))
            self.assertTrue(v32_out["ok"])
            self.assertEqual(v32_out["deterministic_core_sha256"], PINNED_V32_CORE_SHA256)
            self.assertIn("v32-report-file=v32_report.json", gh_out.read_text(encoding="ascii"))

            p_v32_crit = _run({"INPUT_MODE": "v32", "INPUT_SARIF_VERSION": "v3.2", "INPUT_FAIL_ON": "critical", "INPUT_SARIF_OUTPUT": "gate_v32.sarif.json"})
            self.assertEqual(p_v32_crit.returncode, 1, msg=p_v32_crit.stderr)

            p_inv = _run({"INPUT_MODE": "inv-v32", "INPUT_V32_REPORT_OUTPUT": "only_v32.json"})
            self.assertEqual(p_inv.returncode, 0, msg=p_inv.stderr)
            self.assertTrue((work_dir / "only_v32.json").is_file())

            p_patch = _run({
                "INPUT_MODE": "patch-v32",
                "INPUT_FAIL_ON": "none",
                "INPUT_SARIF_OUTPUT": "subnet_v32.sarif.json",
                "INPUT_PATCH_OUTPUT": "subnet_v32.patch",
            })
            self.assertEqual(p_patch.returncode, 0, msg=p_patch.stderr)
            self.assertEqual(hashlib.sha256((work_dir / "subnet_v32.patch").read_bytes()).hexdigest(), PINNED_V32_PATCH_SHA256)

            pwn = td_p / "pwned_v32"
            sym_real = td_p / "keep_v32.txt"
            sym_real.write_text("INTACT_V32\n", encoding="ascii")
            os.symlink(str(sym_real), str(work_dir / "sym_v32.json"))
            os.symlink(str(sym_real), str(work_dir / "sym_v32.patch"))
            t_kag, t_tok, t_sec, t_key, t_env, t_crd, t_pwd = _restricted_tokens()

            neg_cases: List[Tuple[str, Dict[str, str]]] = [
                ("cmd_sub_v32", {"INPUT_MODE": "inv-v32", "INPUT_V32_REPORT_OUTPUT": f"$(touch {pwn}).json"}),
                ("cmd_sub_patch32", {"INPUT_MODE": "patch-v32", "INPUT_PATCH_OUTPUT": f"`touch {pwn}`.patch"}),
                ("cmd_sub_scandir32", {"INPUT_MODE": "patch-v32", "INPUT_SCAN_DIR": f"$(touch {pwn})"}),
                ("invalid_mode", {"INPUT_MODE": "v32;id"}),
                ("invalid_sarif_ver", {"INPUT_SARIF_VERSION": "v99"}),
                ("invalid_verify_v32", {"INPUT_VERIFY_COMMITTED_V32": "yes"}),
                ("invalid_fail_on", {"INPUT_FAIL_ON": "high;id"}),
                ("traversal_v32", {"INPUT_MODE": "inv-v32", "INPUT_V32_REPORT_OUTPUT": "../escape.json"}),
                ("traversal_patch32", {"INPUT_MODE": "patch-v32", "INPUT_PATCH_OUTPUT": "../escape.patch"}),
                ("traversal_scandir32", {"INPUT_MODE": "patch-v32", "INPUT_SCAN_DIR": "../etc"}),
                ("abs_v32", {"INPUT_MODE": "inv-v32", "INPUT_V32_REPORT_OUTPUT": "/tmp/abs_v32.json"}),
                ("abs_patch32", {"INPUT_MODE": "patch-v32", "INPUT_PATCH_OUTPUT": "/tmp/abs_v32.patch"}),
                ("sens_kag", {"INPUT_MODE": "inv-v32", "INPUT_V32_REPORT_OUTPUT": f"{t_kag}_v32.json"}),
                ("sens_tok", {"INPUT_MODE": "inv-v32", "INPUT_V32_REPORT_OUTPUT": f"{t_tok}_v32.json"}),
                ("sens_sec", {"INPUT_MODE": "patch-v32", "INPUT_PATCH_OUTPUT": f"{t_sec}_v32.patch"}),
                ("sens_key", {"INPUT_MODE": "patch-v32", "INPUT_PATCH_OUTPUT": f"{t_key}_v32.patch"}),
                ("sens_env_crd_pwd", {"INPUT_MODE": "v32", "INPUT_SARIF_OUTPUT": f"{t_env}_{t_crd}_{t_pwd}.sarif.json"}),
                ("symlink_v32", {"INPUT_MODE": "inv-v32", "INPUT_V32_REPORT_OUTPUT": "sym_v32.json"}),
                ("symlink_patch32", {"INPUT_MODE": "patch-v32", "INPUT_PATCH_OUTPUT": "sym_v32.patch"}),
                ("newline_v32", {"INPUT_MODE": "inv-v32", "INPUT_V32_REPORT_OUTPUT": "ok.json\nid"}),
                ("double_slash_root_input", {"INPUT_MODE": "v32", "INPUT_AUDIT_INPUT": "//root/nope.json"}),
                ("double_slash_run_input", {"INPUT_MODE": "inv-v32", "INPUT_AUDIT_INPUT": "///run/nope.json"}),
                ("double_slash_etc_scan", {"INPUT_MODE": "patch-v32", "INPUT_SCAN_DIR": "//etc"}),
                ("double_slash_root_scan", {"INPUT_MODE": "patch-v32", "INPUT_SCAN_DIR": "///root"}),
            ]
            self.assertEqual(len(neg_cases), 24)
            for lbl, ov in neg_cases:
                r = _run(ov)
                self.assertEqual(r.returncode, 2, msg=f"case {lbl} returned rc={r.returncode}")
                self.assertFalse(pwn.exists(), msg=f"injection triggered on {lbl}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "INTACT_V32\n")

    def test_14_auditor_cli_adversarial_negatives_day1_double_slash_chmod555_and_13_paid_gpu(self) -> None:
        auditor_cli = str(TOOLS_DIR / "verisubnet_v32_hotkey_childkey_dereg_auditor.py")
        with tempfile.TemporaryDirectory(prefix="v32_aud_neg_") as td:
            td_p = pathlib.Path(td)
            for tok in _restricted_tokens():
                for bad in (td_p / f"out_{tok}.json", td_p / f"dir_{tok}" / "out.json"):
                    rc, _, _ = _call_main(v32_mod, ["--run-bench", "--out-json", str(bad)])
                    self.assertEqual(rc, 2, msg=f"auditor allowed {bad}")
                    self.assertFalse(bad.exists())

            sym_real = td_p / "canary_aud32.txt"
            sym_real.write_text("CANARY_AUD32_OK\n", encoding="ascii")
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
                    ["--run-bench", "--out-json", str(STAGE_ROOT / "bad_v32.json")],
                    ["--run-bench", "--out-json", "/etc/bad_v32.json"],
                    ["--run-bench", "--out-json", "/root/bad_v32.json"],
                    ["--run-bench", "--out-json", "//root/bad_v32.json"],
                    ["--run-bench", "--out-json", "///run/bad_v32.json"],
                    ["--run-bench", "--out-json", "/run/bad_v32.json"],
                    ["--verify-report", "//root/nope.json"],
                    ["--verify-report", "///run/nope.json"],
                    ["--run-bench", "--out-json", str(existing_dir)],
                    ["--unknown-flag"],
                ]
                if os.geteuid() != 0:
                    bad_cases.append(["--run-bench", "--out-json", str(ro_par / "out.json")])
                    bad_cases.append(["--run-bench", "--out-json", str(ro_par / "new_sub" / "out.json")])
                for argv in bad_cases:
                    rc, _, _ = _call_main(v32_mod, argv)
                    self.assertEqual(rc, 2, msg=f"expected rc=2 for {argv}, got {rc}")
                self.assertEqual(sym_real.read_text(encoding="ascii"), "CANARY_AUD32_OK\n")
            finally:
                os.chmod(ro_par, 0o755)

            paid_vars = _paid_gpu_env_vars()
            self.assertEqual(len(paid_vars), 13)
            for var in paid_vars:
                env = {k: v for k, v in os.environ.items() if k not in paid_vars}
                env[var] = "blocked_v32_test"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", auditor_cli, "--version"],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"auditor allowed paid GPU env {var}")

    def test_15_sarif_patch_cli_adversarial_negatives_day1_double_slash_chmod555_and_13_paid_gpu(self) -> None:
        sarif_cli = str(TOOLS_DIR / "verisubnet_v32_sarif_and_patch_exporter.py")
        with tempfile.TemporaryDirectory(prefix="v32_sarif_neg_") as td:
            td_p = pathlib.Path(td)
            for tok in _restricted_tokens():
                bad_s = td_p / f"out_{tok}.sarif.json"
                bad_p = td_p / f"out_{tok}.patch"
                rc1, _, _ = _call_main(sarif32_mod, ["--export-finney-sarif", "--out-sarif", str(bad_s)])
                self.assertEqual(rc1, 2, msg=f"sarif allowed {bad_s}")
                rc2, _, _ = _call_main(sarif32_mod, ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(bad_p)])
                self.assertEqual(rc2, 2, msg=f"patch allowed {bad_p}")

            sym_real = td_p / "canary_sarif32.txt"
            sym_real.write_text("CANARY_SARIF32_OK\n", encoding="ascii")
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
                    ["--validate-sarif", str(COMMITTED_V32_FINNEY_SARIF), "--validate-sarif", str(COMMITTED_V32_FINNEY_SARIF)],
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
                    rc, _, _ = _call_main(sarif32_mod, argv)
                    self.assertEqual(rc, 2, msg=f"expected rc=2 for {argv}, got {rc}")
                self.assertEqual(sym_real.read_text(encoding="ascii"), "CANARY_SARIF32_OK\n")
            finally:
                os.chmod(ro_par, 0o755)

            paid_vars = _paid_gpu_env_vars()
            for var in paid_vars:
                env = {k: v for k, v in os.environ.items() if k not in paid_vars}
                env[var] = "blocked_v32_sarif_test"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", sarif_cli, "--version"],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"sarif CLI allowed paid GPU env {var}")

    def test_16_honest_scope_lock_and_sha256sums_manifest_complete(self) -> None:
        rep = json.loads(COMMITTED_V32_REPORT.read_text(encoding="ascii"))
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
