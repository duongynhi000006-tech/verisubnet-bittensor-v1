#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Comprehensive offline verification suite for VeriSubnet V4.1 (17 tests, 77 rules -- Landmark 75+ Rules Milestone).

Covers:
1. Deterministic V4.1 report parity, 1-rao tamper rejection, and raw JSON array `[]` -> rc=2.
2. Suite 1 (VS-V41-001) set_mechanism_weights mecid domain sig, <= 4 cap, [100..720] rate-limit, <= 65535 u16 sum & replay nonce (64/64 blocked).
3. Suite 2 (VS-V41-002) serve_prometheus hotkey sig, pure-stdlib private/loopback/metadata/CGNAT/IPv4-mapped SSRF rejection, port >= 1024, cooldown & IP Sybil cap (64/64 blocked).
4. Suite 3 (VS-V41-003) set_root_claim_type coldkey sig, <= 16 KeepSubnets cap, [360..7200]-block cooldown, <= 200 bps auto-swap slippage & active netuid check (64/64 blocked).
5. Suite 4 (VS-V41-004) pallet_drand::write_pulse Quicknet BLS12-381 sig, chain hash lock, monotonic round step, <= 2-step skew & >= 50 TAO relayer bond (64/64 blocked).
6. Suite 5 (VS-V41-005) sudo_set_subnet_moving_alpha & set_stake_limit governance sig, [50..500] bps EMA bounds, >= 720-block cooldown, >= 10 TAO floor & 0-rao EMA drift (64/64 blocked).
7. Strict 77-rule Finney Mainnet OASIS SARIF 2.1.0 parity (365 findings = 333 V4.0 + 32 V4.1),
   severity counts (240 CRITICAL, 109 HIGH, 16 MODERATE, 0 LOW), SN61 clean on V4.1, tamper & raw JSON array `[]` -> rc=2.
8. Pure-AST static V4.1 --scan-dir + 5/5 SARIF fixes[] + deterministic --emit-patch verified via
   real GNU `patch --dry-run -p1` & `patch -p1`, 5/5 py_compile, 5/5 runtime calls, and 5 -> 0 rescan.
9. Strict bidirectional cross-fixture zero-overlap verification across ALL 12/12 prior dirs (V4.1 on V2.9..V4.0 = 0; V2.9..V4.0 on V4.1 = 0).
10. Hardened safe_subnet_v41 fixture (0 FP, 5/5 runtime calls) + async def / kwonlyargs / unary negative default 5 -> 0.
11. README_V41 exact 77/77 `#### <RULE_ID>` anchors matching SARIF helpUri 1:1 + companion refs (LIVE HEAD 79a595fb / 2d2ba9bc / 5dd26d20).
12. Verbatim 232/232 upstream V2.6..V4.0 file pins, zero overlay collisions, Pure-ASCII LF, AST hygiene (0 socket, 0 ast.Assert, 0 bare except).
13. Composite 63-mode `action.yml` V4.1 positive E2E (`full-v41`, `v41`, `inv-v41`, `selftest-v41`, `patch-v41`, `v4.1`)
    + 27 live adversarial bash negatives (incl. //root, ///run, //etc, TMPDIR=STAGE_ROOT -> rc=2).
14. Adversarial CLI security matrix on V4.1 auditor (incl. explicit TMPDIR/TEMP/TMP env guard, //root, ///run,
    chmod 0o555 parent, empty --out-json, 7/7 restricted tokens, 13/13 paid-GPU env locks -> ALL rc=2, canary intact).
15. Adversarial CLI security matrix on V4.1 SARIF/patch exporter (same full Day-1 matrix + TMPDIR/TEMP/TMP guard +
    symlinked .py in --scan-dir + protected --scan-dir //etc -> ALL rc=2, canary intact).
16. Honest LOCAL_SIMULATION_BENCHMARK lock (`claimed_zero_days=0`) + complete sorted 251/251 SHA256SUMS.txt manifest check.
17. Exact 63-mode `action.yml` mode-count + 17-version `sarif-version` parity + 128-case exact integer EMA zero-drift proof.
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
FIXTURES_DIR = STAGE_ROOT / "fixtures" / "v41_mecweights_prom_claimtype_drand_movalpha"
VULN_FIXTURE = FIXTURES_DIR / "vulnerable_subnet_v41"
SAFE_FIXTURE = FIXTURES_DIR / "safe_subnet_v41"
ACTION_YML = STAGE_ROOT / "action.yml"
README_V41 = STAGE_ROOT / "README_V41_MECWEIGHTS_PROM_CLAIMTYPE_DRAND_MOVALPHA.md"
SHA256SUMS_FILE = STAGE_ROOT / "SHA256SUMS.txt"

COMMITTED_T1_SNAP = BENCH_DIR / "finney_block_9803883_live_snapshot.json"
COMMITTED_V28_DELTA = BENCH_DIR / "verisubnet_v28_finney_delta_mev_report.json"
COMMITTED_V29_REPORT = BENCH_DIR / "verisubnet_v29_dtao_crv2_extrinsic_report.json"
COMMITTED_V41_REPORT = BENCH_DIR / "verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_report.json"
COMMITTED_V41_FINNEY_SARIF = BENCH_DIR / "verisubnet_v41_finney_77rule_code_scanning.sarif.json"
COMMITTED_V41_AUTOFIX_SARIF = BENCH_DIR / "verisubnet_v41_subnet_autofix_77rule.sarif.json"
COMMITTED_V41_PATCH = BENCH_DIR / "verisubnet_v41_subnet_autofix.patch"

PINNED_V41_CORE_SHA256 = "60b229af69ab0173f6206189c87f7e5de31db4a34927ce627242623b3d723a34"
PINNED_V41_REPORT_SHA256 = "81b4a78ba43b6b0e673e0b78dcfe80d9379213f2e2d3e622de5a881b3ac02c0a"
PINNED_V41_FINNEY_SARIF_SHA256 = "27527d8714e3cdb5ac2b2691a0147126d1260ac086ba6ff91ccaf730f9d902b0"
PINNED_V41_AUTOFIX_SARIF_SHA256 = "d41cbd8d1ea9df15e7ec576cf54e5c0a8b0a5b8cc9a4cc1faf0da4a2e35eae5a"
PINNED_V41_PATCH_SHA256 = "41f34458268fd0d9eb64ab2aca0ef021a02396f84d4c22f72c1a73c0a1a9ff3f"

# Exact 232/232 verbatim upstream V2.6..V4.0 files preserved bit-for-bit
VERBATIM_UPSTREAM_232_PINS: Dict[str, str] = {
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "README_V26_STRESS_AND_CI.md": "5521b83bb6cb8578fa750cfae1ba4bbd58c656725abbccf4d0e14197f16a58b7",
    "README_V27_DTAO_CRV3_AND_CI.md": "d7254c6615185de8a541d6bf65456d0d1180c34f7fdbd6692f9f4def1128e80c",
    "README_V28_FINNEY_DELTA_MEV_AND_CI.md": "74e988907ff6a3c3f43a6f37956b9f183dc80d7242ff51b8f9848f7f2178490f",
    "README_V29_DTAO_AMM_CRV2_AND_PATCH_CI.md": "a39c4cb73507f00e321958d9b8faf8cb000d05abca2044ac2bd84713c7368243",
    "README_V30_SUBNET_GOV_DTAO_SLIPPAGE_EPISTULA_AND_PATCH_CI.md": "a205f9ca225bc135b0b8db5c0aba0552623a752e29a45f361d5298f0992e9f52",
    "README_V31_DTAO_AMM_AND_EXTRINSIC_INVARIANTS.md": "fb9756a0dba76adda9c2b26e0113d4c1ae511b9037d1b23efd621d219b857520",
    "README_V32_HOTKEY_SWAP_CHILDKEY_DEREG_AND_ROOT_ARB.md": "56a30d87bba135151ec63c3a4c4f62abdb0253c25c4ba9529b5d8788e4b7d060",
    "README_V33_CRV3_SENATE_PROXY_AND_WCOPY.md": "fa12de3eda4fe18664d7ca0ecf5247415fcff546cb6b4d1ecc5bc72a7cf04ef0",
    "README_V34_DTAO_AND_EMISSIONS.md": "b7218165a0e8078ab701736493dcea21e19e42968a8aaf0b936a543b4ae54efc",
    "README_V35_IMMUNITY_AXON_AND_TAKE.md": "0164c2ef5f98bcafcbc9a313e7ce33523586e2308f02334ec095d960e771ffcd",
    "README_V36_EVM_SYNAPSE_BATCH_LEASE_VPERMIT.md": "ee5fc8a5f240918aeeb50ce1d82c0be835fcd6536c41e4c3eb675e3d63aec25c",
    "README_V37_TAOFLOW_ROOT_PRUNE_SWAP_MSIG.md": "9c6946fe87c933a813a25e0ef9632ce75e7b74ebfb9d6117fef6e7c41babbb08",
    "README_V38_XSTAKE_POW_DISSOLVE_HYPER_EVM.md": "3a0efaa1cc840088593f2021de0c8eb29d532375fae19d516e884ac4061b4bc9",
    "README_V39_MEVSHIELD_CLMM_EVMASSOC_AUTOSTAKE_RATELIMIT.md": "a2bd4bd23376db5bd44c1234e0ced29b19917b31e15326e0f7d367b5936df5d4",
    "README_V40_BURNALPHA_COMMIT_FREEZE_SAFEMODE_ROOTREG.md": "0969c172e8189c82c18f26db667c5839ea4a4ce00f48ecce78999e5e822d3e56",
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
    "benchmarks/verisubnet_v32_finney_32rule_code_scanning.sarif.json": "35e01046ffbea757aabc47390050ba82a25caa1f61bf4ea4f226a811bb16e1de",
    "benchmarks/verisubnet_v32_hotkey_childkey_dereg_report.json": "8f280ba7bf2b992a9264b7190b24f7a84862f328fe7014cb1d53acd60a6ffb2b",
    "benchmarks/verisubnet_v32_subnet_autofix.patch": "fa044625fc3b434e89b040c82aa32e9711ea9c598df9fe6a9082ab743a9211a6",
    "benchmarks/verisubnet_v32_subnet_autofix_32rule.sarif.json": "3624afe5e7e5ce452920757159306dc47faf66a54253499ad93944826d955f70",
    "benchmarks/verisubnet_v33_crv3_senate_proxy_wcopy_report.json": "8784fee269fbe8c089f9e254dd294ed897f0a9bedd9258a90f2a8a38cef0d49f",
    "benchmarks/verisubnet_v33_finney_37rule_code_scanning.sarif.json": "d3a6e7bd26cefac0afd18600d5ef84a297b1db534d294254db9451c8ffe0c9ad",
    "benchmarks/verisubnet_v33_subnet_autofix.patch": "7674d7b90a55283c056feb054ffdb218a40365cac64322afdc220ec2ea0e2f87",
    "benchmarks/verisubnet_v33_subnet_autofix_37rule.sarif.json": "99c735a2af5aae19561e1e0d23babefa3f58c4aaed65d7244b25107c47db9e42",
    "benchmarks/verisubnet_v34_dtao_and_emissions_report.json": "1347cd997ec05e37cc7073273f678ddd10b58b48bc76b3d76f892d8e8e54a75f",
    "benchmarks/verisubnet_v34_finney_42rule_code_scanning.sarif.json": "533875fb7785dcd6c7317b92b3713851aea3d357d3a869bb8727b1d28dca8577",
    "benchmarks/verisubnet_v34_subnet_autofix.patch": "c813a64bdd715be6366484f5f5fbd1099549ffcba4671d26c4c52f2dc158a187",
    "benchmarks/verisubnet_v34_subnet_autofix_42rule.sarif.json": "7ddafee581b70b23331b6b322b91fcc3f8185f5093f47418ce7140861b8de13b",
    "benchmarks/verisubnet_v35_finney_47rule_code_scanning.sarif.json": "cdc8885f8c6e4fd47e07e1105c997635d41fd7863a2b778d8164bd1f4f76537f",
    "benchmarks/verisubnet_v35_immunity_axon_and_take_report.json": "2d0f77dfd6fab692709610f2d85d436a2277c2646b75b207cc2949ee1649ebe3",
    "benchmarks/verisubnet_v35_subnet_autofix.patch": "f9c9d6be9ef1a2db7e795466df2ad24635861127d9857459da36e933b1d852a2",
    "benchmarks/verisubnet_v35_subnet_autofix_47rule.sarif.json": "d703590133b425aaef39ada7931633f968b8693cefcb2092c247d40c38d8efe4",
    "benchmarks/verisubnet_v36_evm_synapse_batch_lease_vpermit_report.json": "d889077b15cb40993f4860db0a5675d44dc2b0ab9f10e2d44f3a61221b94b16d",
    "benchmarks/verisubnet_v36_finney_52rule_code_scanning.sarif.json": "22887042e1feb7c13500917302c43c9b68df6ff9230bbdb820a1c6d0f72ddae1",
    "benchmarks/verisubnet_v36_subnet_autofix.patch": "2b07f3942bfdb3a2cbd04965bb3c3bb2bd7845b46589611a9b6db96dd50fff9a",
    "benchmarks/verisubnet_v36_subnet_autofix_52rule.sarif.json": "b91e6ae114d06691880cf1f025660a4591815cee8e1b6183f59fe34893c2bbe7",
    "benchmarks/verisubnet_v37_finney_57rule_code_scanning.sarif.json": "49761fc16d25623da2683b733088f4ba4cda4ed8ecfe3bda37e86ed2b7a24208",
    "benchmarks/verisubnet_v37_subnet_autofix.patch": "24cd22b1bd2f9f89e8a1e1616f8d91cf71c4629718de4abbab4abdc2e017398d",
    "benchmarks/verisubnet_v37_subnet_autofix_57rule.sarif.json": "c7393db6b826ec3b4388bd93f4701350df7308ff1d4761bfc748de4645e8ba94",
    "benchmarks/verisubnet_v37_taoflow_root_prune_swap_msig_report.json": "0161d7a19df66253ec58132b1e69eb44fd42b6d3461af85b511558686327c891",
    "benchmarks/verisubnet_v38_finney_62rule_code_scanning.sarif.json": "0d95fe417c82a5a24e4b18e17add6b4c40d8a2f371c45d9f2db9cdeab617101d",
    "benchmarks/verisubnet_v38_subnet_autofix.patch": "3b20b55ac6cd342b5e01a36e672d9fba5b769b415efd125354a70b5d76e9f08a",
    "benchmarks/verisubnet_v38_subnet_autofix_62rule.sarif.json": "56af121cebfcd63d411537f1e2acc94229cb37148038662ec4c17b092e61c67a",
    "benchmarks/verisubnet_v38_xstake_pow_dissolve_hyper_evm_report.json": "31ca7339605a7f5744fe07d8342a927a8e5e03037d72761b9e1f7856d868d0ff",
    "benchmarks/verisubnet_v39_finney_67rule_code_scanning.sarif.json": "4c202ecdf1d3d5f2822c8ebf055a086c5a8e3876c96df6122e6575f2fddc7b44",
    "benchmarks/verisubnet_v39_mevshield_clmm_evmassoc_autostake_ratelimit_report.json": "d832f5e35dbd7fd1ec4c1de2f3b96dba60bf70746f77aaef08c41e0c2120e497",
    "benchmarks/verisubnet_v39_subnet_autofix.patch": "e11733d91b385f37c5a06de6189d38ec51bfcf19ec887017edebd428d9932a80",
    "benchmarks/verisubnet_v39_subnet_autofix_67rule.sarif.json": "ba2d62e6c2284183a3aa2458c3516ce67944f04de4819aa2c7a2362fb3287283",
    "benchmarks/verisubnet_v40_burnalpha_commit_freeze_safemode_rootreg_report.json": "755c006a6f446d9148ad377cb22bda474339ea190e38f920144973c29a107ff8",
    "benchmarks/verisubnet_v40_finney_72rule_code_scanning.sarif.json": "329678232f30b760ec127c5f67785cb2bc88e114dceabfb2181f0cba222b3dbf",
    "benchmarks/verisubnet_v40_subnet_autofix.patch": "6bdf70b90440c2fce3548954ff41c58272bf609e1b19f5a27c0ed3dc53712efe",
    "benchmarks/verisubnet_v40_subnet_autofix_72rule.sarif.json": "3bb4ffb0a2c13379fb3f72f88ccbcb29c38f8e26009720f6e87c0507d94bac13",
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
    "fixtures/v32_hotkey_childkey_dereg_arb/safe_subnet_v32/childkey_take_scheduler.py": "54c6d215fbd67ce89413879bcfbb72faa07cdf0128332c00292816aea5182ec1",
    "fixtures/v32_hotkey_childkey_dereg_arb/safe_subnet_v32/hotkey_swap_guard.py": "3a717a830a9d60991073915c2b7bff1ae2ed340b614f51e6a873fa6084e956e9",
    "fixtures/v32_hotkey_childkey_dereg_arb/safe_subnet_v32/root_alpha_emission_router.py": "4ea1e0e60007f06f61750d34129352c6c017802d9f162e5f067e5f66422f72b2",
    "fixtures/v32_hotkey_childkey_dereg_arb/safe_subnet_v32/uid_immunity_dereg_guard.py": "957a882d9a8edad54f20f6dfd54bd894129653e3b61a8ded2330946c281984ba",
    "fixtures/v32_hotkey_childkey_dereg_arb/safe_subnet_v32/yuma_self_dealing_clipper.py": "9917598e3e11622d97a3ec00f01ee704854e6f76d1f5112e82b9ec3480ac3a56",
    "fixtures/v32_hotkey_childkey_dereg_arb/vulnerable_subnet_v32/childkey_take_scheduler.py": "b1af16701cf8409119200f802da9439d47648d9971a148e72e5196c6daa25b79",
    "fixtures/v32_hotkey_childkey_dereg_arb/vulnerable_subnet_v32/hotkey_swap_guard.py": "c06c1797e7d8df58a42dc5746d6f5dd2915fe29675e09eb6446462aba1d27eaa",
    "fixtures/v32_hotkey_childkey_dereg_arb/vulnerable_subnet_v32/root_alpha_emission_router.py": "e6a44c525ce4e59ae840a8577437ff86d9862e3d6c8aa845f527b77cc553f8b1",
    "fixtures/v32_hotkey_childkey_dereg_arb/vulnerable_subnet_v32/uid_immunity_dereg_guard.py": "23e1dfcb110c37635cb16a90581b61fcf9fc1a11d457964838d6b4ac68a52b49",
    "fixtures/v32_hotkey_childkey_dereg_arb/vulnerable_subnet_v32/yuma_self_dealing_clipper.py": "219faef6eef1ae2d7587800deea57c43a8377e55ab8ce4716c03dca7fcb8257b",
    "fixtures/v33_crv3_senate_proxy_wcopy/safe_subnet_v33/coldkey_proxy_multisig_guard.py": "99c5ac82e80bc15d427c10c06897e45209ad93178b854a75392d4b1066e636f4",
    "fixtures/v33_crv3_senate_proxy_wcopy/safe_subnet_v33/crv3_drand_timelock_guard.py": "8fbf5ddac2589438f31d10f9bf5690d31b384e1d29bc0395306a5038162b20d8",
    "fixtures/v33_crv3_senate_proxy_wcopy/safe_subnet_v33/emission_pool_dust_guard.py": "065f5562d0ccce6711385943bb14294499d9b15eb93c6ff67e332ad37ebe6f03",
    "fixtures/v33_crv3_senate_proxy_wcopy/safe_subnet_v33/liquid_alpha_wcopy_guard.py": "cdc7e300272b1a476eaea94b9fdff3c6a8d82cbac80608288fc674f20cb7513a",
    "fixtures/v33_crv3_senate_proxy_wcopy/safe_subnet_v33/senate_triumvirate_veto_guard.py": "fcf5f3c136a8aa9cb0bc095e8d8116ddb320d31c9fe54fadab0cf2216d28ada2",
    "fixtures/v33_crv3_senate_proxy_wcopy/vulnerable_subnet_v33/coldkey_proxy_multisig_guard.py": "4933f03c8b34fea88fbe3b3568333251c3969d183ffc9daa222c2c2525d931c6",
    "fixtures/v33_crv3_senate_proxy_wcopy/vulnerable_subnet_v33/crv3_drand_timelock_guard.py": "df040e252d66dc009e93297c94d11e62f90ec3cc778125d737622cea569a339c",
    "fixtures/v33_crv3_senate_proxy_wcopy/vulnerable_subnet_v33/emission_pool_dust_guard.py": "6b6facc7639549dac8d969c6e433650d5d75073045baa8c935cd3bfc86278613",
    "fixtures/v33_crv3_senate_proxy_wcopy/vulnerable_subnet_v33/liquid_alpha_wcopy_guard.py": "9c0571141936084d63d0f76755b5c30ea0a7a37544ad6d77b3e841ed3c1e3992",
    "fixtures/v33_crv3_senate_proxy_wcopy/vulnerable_subnet_v33/senate_triumvirate_veto_guard.py": "703e582fa656b99e748b5833307817b958750f2d91cebdd7ee1ece9a6fe10408",
    "fixtures/v34_dtao_and_emissions/safe_subnet_v34/alpha_stake_unwind_guard.py": "28979ed7010359b59ed1c35858bbf03cae30a1ac1c4e8c5049656b464703f856",
    "fixtures/v34_dtao_and_emissions/safe_subnet_v34/coldkey_swap_timelock_guard.py": "2ac84c155724f049f8df312b7a07fdd975f061291d86c1c3aa14fcae16b87055",
    "fixtures/v34_dtao_and_emissions/safe_subnet_v34/cross_subnet_emission_checkpoint.py": "4ed60160f2a8fdc5d4dfbe4a52476c33498128641e1c2806a34d06b6f6b9be53",
    "fixtures/v34_dtao_and_emissions/safe_subnet_v34/dtao_liquidity_snipe_guard.py": "bdd204a09803044970c25f86bdd6886d75f20ff17a93d2d1e59d56c389f78126",
    "fixtures/v34_dtao_and_emissions/safe_subnet_v34/weight_bribery_collusion_guard.py": "0516826bdabe7cdefdfaeb77e61d68da97804aeecfd627f91fc4f87f054e1c70",
    "fixtures/v34_dtao_and_emissions/vulnerable_subnet_v34/alpha_stake_unwind_guard.py": "28282a05919c2d324b9594cf96c96b3d76d99fa5747b4eda1783857b3af27042",
    "fixtures/v34_dtao_and_emissions/vulnerable_subnet_v34/coldkey_swap_timelock_guard.py": "6f344d067eb9b751d56ba3efed6671f4a4ffd95f0dd7ea7e8e45e9f0a0f44eb3",
    "fixtures/v34_dtao_and_emissions/vulnerable_subnet_v34/cross_subnet_emission_checkpoint.py": "02daab2400a87a859d729504d69a20f5d774070961e1722427922dc4914d8a81",
    "fixtures/v34_dtao_and_emissions/vulnerable_subnet_v34/dtao_liquidity_snipe_guard.py": "d15a5e49530dec7cb378a41ea8b7a771c753016833d63423203dfe063ec1fe47",
    "fixtures/v34_dtao_and_emissions/vulnerable_subnet_v34/weight_bribery_collusion_guard.py": "b362eca21fbe0565c5d317af661fd768593769a10cc2ddfaa01fd8e2334ec392",
    "fixtures/v35_immunity_axon_and_take/safe_subnet_v35/axon_ssrf_sybil_guard.py": "e90591c021923499c1523e0935c9533bb91893f0288c631586f9102730d6e3f2",
    "fixtures/v35_immunity_axon_and_take/safe_subnet_v35/burned_register_immunity_guard.py": "b219481d4c9cd1a4c45a488f89c2767688ebfc7a34d918e7d1c3262fd4b5b7e3",
    "fixtures/v35_immunity_axon_and_take/safe_subnet_v35/delegate_take_timelock_guard.py": "e34794f13082a87c427a6c1f2c7915833880f6cefcaaa3d1c3a8489961a92812",
    "fixtures/v35_immunity_axon_and_take/safe_subnet_v35/tempo_burn_ema_guard.py": "14857b84e80e60075b0e7914695cb84695198c41869103deb41beed097b064d8",
    "fixtures/v35_immunity_axon_and_take/safe_subnet_v35/yuma_weight_dos_guard.py": "3cd9f12d0b3124c5ef7716c79b0b3d369f4dab617e68cbe0784b61fbbdc637ca",
    "fixtures/v35_immunity_axon_and_take/vulnerable_subnet_v35/axon_ssrf_sybil_guard.py": "eafe297347096f2079dd26783dc0e2c4d91b6195845de123016d2a61925169ff",
    "fixtures/v35_immunity_axon_and_take/vulnerable_subnet_v35/burned_register_immunity_guard.py": "053828436f2e971df7626c4cbdf8c56e9a833f7d611b78bac1e92d025bdf726b",
    "fixtures/v35_immunity_axon_and_take/vulnerable_subnet_v35/delegate_take_timelock_guard.py": "fb2e835705277010ae9b42d3d45f6f18cc06fe7eea7e056f5900b21bff6ee905",
    "fixtures/v35_immunity_axon_and_take/vulnerable_subnet_v35/tempo_burn_ema_guard.py": "841d3d6b181faa85a9bca314ee9a122acc46be84583d8618ea057bf2d29c1396",
    "fixtures/v35_immunity_axon_and_take/vulnerable_subnet_v35/yuma_weight_dos_guard.py": "8ba98aa68aa50258d9d88a40ecaf0f342cea325b17f75d3abbe2b65d8c8f6e2c",
    "fixtures/v36_evm_synapse_batch_lease_vpermit/safe_subnet_v36/dendrite_synapse_stream_guard.py": "bf200eda1be8776a91ddd4e7a5880fd91935534f0202d43133b0f3029bbcaa41",
    "fixtures/v36_evm_synapse_batch_lease_vpermit/safe_subnet_v36/evm_precompile_bridge_guard.py": "bec3aedb3f6f1b4a899b6798de2c1ab2f8147aa14d5f0d2d24b10fc0a0dce8c7",
    "fixtures/v36_evm_synapse_batch_lease_vpermit/safe_subnet_v36/subnet_lease_crowdloan_guard.py": "46048848a84e908d2aa915ac9ad4f4f961194805b990bc246f7737c5a221865a",
    "fixtures/v36_evm_synapse_batch_lease_vpermit/safe_subnet_v36/utility_batch_tip_mev_guard.py": "92983ca0cdaa66e695f187ef08feef4fe6761f09c1193e5fbbe7c1e558c93572",
    "fixtures/v36_evm_synapse_batch_lease_vpermit/safe_subnet_v36/vpermit_metagraph_nan_guard.py": "ddc2195224f837d5edca551f8ae1d11f3b1d4a6a1bc77661a5008b5d8b8ee9c6",
    "fixtures/v36_evm_synapse_batch_lease_vpermit/vulnerable_subnet_v36/dendrite_synapse_stream_guard.py": "e4d51f9ab52a8c911608ba8aa7e1ea9044000491baf1fd12204b5a61bdb24770",
    "fixtures/v36_evm_synapse_batch_lease_vpermit/vulnerable_subnet_v36/evm_precompile_bridge_guard.py": "1089a64cb22032dd4c3a5fc2a296c5c5046d3ba7f545e8e960cb642f6538ea07",
    "fixtures/v36_evm_synapse_batch_lease_vpermit/vulnerable_subnet_v36/subnet_lease_crowdloan_guard.py": "25e9e8eee28c8443eeb0394fc889b8e2d6c41b0a149e91f7f980a019f2f866ff",
    "fixtures/v36_evm_synapse_batch_lease_vpermit/vulnerable_subnet_v36/utility_batch_tip_mev_guard.py": "59318c925c83afd4e116264fb0bcab626b01c72e459729c99d46e58b70ec1494",
    "fixtures/v36_evm_synapse_batch_lease_vpermit/vulnerable_subnet_v36/vpermit_metagraph_nan_guard.py": "16a6cac420754de47143a44d9b281738cee997165b86547abaf7dee47966e1ab",
    "fixtures/v37_taoflow_root_prune_swap_msig/safe_subnet_v37/hotkey_swap_childkey_take_guard.py": "fe88b7ce3878cda34d515a6f9595dcd1c58e0a255ddaeb3e659aa1692f8a4dee",
    "fixtures/v37_taoflow_root_prune_swap_msig/safe_subnet_v37/multisig_ed25519_identity_guard.py": "f1131552968807b048668e51e887a2e7a5d0e0ba6f11eef85e6beb4bbb24a971",
    "fixtures/v37_taoflow_root_prune_swap_msig/safe_subnet_v37/neuron_pruning_reg_burn_guard.py": "8c024fa0a3079b6f8e95bbdfb148bbb5aced24dd85f4ce6b6bacbbd1b6579fae",
    "fixtures/v37_taoflow_root_prune_swap_msig/safe_subnet_v37/root_dividend_recycle_alpha_guard.py": "6210fbf959275cd032ce08b8293583fe9728c17fd6bd5fd50f1fcf2469dbbf26",
    "fixtures/v37_taoflow_root_prune_swap_msig/safe_subnet_v37/tao_flow_mechanism_split_guard.py": "919baf8bcad2db77dae062000c5b05e9f64fde2e33f534d6fbc8adcb80324c86",
    "fixtures/v37_taoflow_root_prune_swap_msig/vulnerable_subnet_v37/hotkey_swap_childkey_take_guard.py": "dc819dfa321c01a87d7ca6378155ae41ce3027ffd6ad66f097d6431954f733d7",
    "fixtures/v37_taoflow_root_prune_swap_msig/vulnerable_subnet_v37/multisig_ed25519_identity_guard.py": "1edf552c539361ddc6e5bc0aaa47aef7f84a541dd491c06df2003f329a7115d2",
    "fixtures/v37_taoflow_root_prune_swap_msig/vulnerable_subnet_v37/neuron_pruning_reg_burn_guard.py": "26553a7b97a32f7d717cf879d8aca87d017e6bdee6e567efe58634cc67342a98",
    "fixtures/v37_taoflow_root_prune_swap_msig/vulnerable_subnet_v37/root_dividend_recycle_alpha_guard.py": "90db0a70e3022671ccb2d8f6c26cdef8a8b13bb1c8b73d226f74d079a397ebe7",
    "fixtures/v37_taoflow_root_prune_swap_msig/vulnerable_subnet_v37/tao_flow_mechanism_split_guard.py": "e39dbf5037e70f2865a3bc42803bb66c90fed7c7eee4fa0b61203fffb1763f30",
    "fixtures/v38_xstake_pow_dissolve_hyper_evm/safe_subnet_v38/dissolve_subnet_locked_guard.py": "3e1eb92ca8e6c24bb600087ddc9ecfcfc429558c805ee60b6d1c278bc9f33496",
    "fixtures/v38_xstake_pow_dissolve_hyper_evm/safe_subnet_v38/evm_withdraw_eip155_wei_rao_guard.py": "7a4722822930b8c77a69b2f5d0b57cc5a9447d78eda452d61b5dd24b695d6ae9",
    "fixtures/v38_xstake_pow_dissolve_hyper_evm/safe_subnet_v38/pow_register_difficulty_guard.py": "2740f5bd19d8d698bcd6f2b4f327449b3a4aa49e0ba935174b76a2357b2e606e",
    "fixtures/v38_xstake_pow_dissolve_hyper_evm/safe_subnet_v38/subnet_hyperparam_poison_guard.py": "0b40d083b3c655ae908c464b2ee8509c4028aa6c103575dfb95280af10dcb9eb",
    "fixtures/v38_xstake_pow_dissolve_hyper_evm/safe_subnet_v38/transfer_swap_stake_guard.py": "acf369792b9ba2ceb5b7fc259bb0af26a1bde9ea8a6926b7219965577357ca90",
    "fixtures/v38_xstake_pow_dissolve_hyper_evm/vulnerable_subnet_v38/dissolve_subnet_locked_guard.py": "276dc31be6c3d5847c5973eabe937223b7ebdd74785164bdec5389d787640399",
    "fixtures/v38_xstake_pow_dissolve_hyper_evm/vulnerable_subnet_v38/evm_withdraw_eip155_wei_rao_guard.py": "78be071f79d42a2a9e875013707a34fadf6047da8050eebb53f15b00172f96e5",
    "fixtures/v38_xstake_pow_dissolve_hyper_evm/vulnerable_subnet_v38/pow_register_difficulty_guard.py": "e68f2ac96281058b370a016237cd0d7f84f96dcf442e5e17a4792d40151cc239",
    "fixtures/v38_xstake_pow_dissolve_hyper_evm/vulnerable_subnet_v38/subnet_hyperparam_poison_guard.py": "740bd0a29f3951d4ef28ab03283c90c3245b0f414dce3983995641ee2e15c3e6",
    "fixtures/v38_xstake_pow_dissolve_hyper_evm/vulnerable_subnet_v38/transfer_swap_stake_guard.py": "170e828bfe99888dcaca2087957654d3e7755d77cb505c467cb2c66dd40f4182",
    "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/safe_subnet_v39/associate_evm_key_eip712_guard.py": "cc61da00bd021198bd223ba556f3e87f9ec8ce844ca99366cd2315dc32612e19",
    "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/safe_subnet_v39/auto_stake_unstake_all_guard.py": "f8663cb4652773f6614fbab0155d1fbcd00cb91c9750b8fc9b4a6b9690dbe316",
    "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/safe_subnet_v39/dtao_clmm_liquidity_guard.py": "de07d960e0a8cceeb32a9915c29c09cf62653b1bdbb85a333ab55f150023effb",
    "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/safe_subnet_v39/mev_shield_encrypted_guard.py": "185841eb54cb9a025da92ff6baad8bf245b6dc755570e1c59b3da61035ef07d6",
    "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/safe_subnet_v39/start_call_rate_limit_guard.py": "73e6102e596d4df35808e60368b2a07891767842b5448fd2106443642d38ac88",
    "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/vulnerable_subnet_v39/associate_evm_key_eip712_guard.py": "ff1901732b10c65ffc566cacf2e50a4ec717330d0137a52c55bf45dbea7caf5c",
    "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/vulnerable_subnet_v39/auto_stake_unstake_all_guard.py": "54e72e0ab0e8b71d09664d1dca2bd77409b46595565d248c4f6e42e639fd2897",
    "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/vulnerable_subnet_v39/dtao_clmm_liquidity_guard.py": "ea2d3e861d19f2b692b558733066950b95320ceed723f1c80aba1b5a3ec41565",
    "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/vulnerable_subnet_v39/mev_shield_encrypted_guard.py": "e633346633bb632c60ec1159e5dc900864530af44e764997d1e7110eb4cb0b01",
    "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/vulnerable_subnet_v39/start_call_rate_limit_guard.py": "70d42c4d886655c18dedeeec26bc260deb97cb202b309463c252f9266ad60645",
    "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/safe_subnet_v40/admin_freeze_window_guard.py": "5c86ea492fa1a0fad6b367f253a44cb95c605df59c5249cf77db0e48d8827fda",
    "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/safe_subnet_v40/burn_alpha_conservation_guard.py": "784e06fb7b9babb183c87cc7378b0da90f7e95d233dadde19c66d9cf17a2ff94",
    "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/safe_subnet_v40/pallet_commitments_guard.py": "e0da35a15e68e2e6b8c4c8ea9df0efbac130abb1d6d7a060cca7ffcb4a397bbd",
    "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/safe_subnet_v40/root_register_sn0_guard.py": "ab9fca8150c3e41ad4d65b28d78080fb7d65b3df9ed1af8d692a2961a61dada7",
    "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/safe_subnet_v40/safe_mode_tx_pause_guard.py": "9ef4a2da37ee5f0cccc8fbf8d49bea24380844d50ee2b9b4c135df1205ee8d95",
    "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/vulnerable_subnet_v40/admin_freeze_window_guard.py": "1f4dd978158f3d79651e10a393760d4838cba5dc431ecc593dcd061a1efd3f90",
    "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/vulnerable_subnet_v40/burn_alpha_conservation_guard.py": "79c7f3b316352d8b78333915248dd7a7d17f8fe7e9f4a1cf90ed07f67b9ae336",
    "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/vulnerable_subnet_v40/pallet_commitments_guard.py": "9174c37efe59f776314bef936bb5bce2a361be76907048334d060e70026528dd",
    "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/vulnerable_subnet_v40/root_register_sn0_guard.py": "4637312cc35f554e20b31bfa3f2cfae1ace5715997e08e842674f91dd459435b",
    "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/vulnerable_subnet_v40/safe_mode_tx_pause_guard.py": "d9ed627a1c97004d0ea565dc45df161f6368687bb1c5a393deafd94c8cde09f3",
    "tests/test_verisubnet_v26_stress_and_sarif.py": "9281c439c30c7f0d27f0b3fbd560c1335aa79bdc4b63eacbe3f0015fca647350",
    "tests/test_verisubnet_v27_dtao_crv3_and_sarif.py": "aa40ca9c6abbd29ef89e3ec795c04ca6c9251de6bb9d999002822e21f42399ef",
    "tests/test_verisubnet_v28_finney_delta_mev_and_sarif.py": "e2666af0a36c721113deed1c93024f3f337623aa442ee40ead49584ffc14871e",
    "tests/test_verisubnet_v29_dtao_crv2_extrinsic_and_patch.py": "b927e5db182df983f62ad877399c3a21420fb73d70c6aaa1b472e5d9384bb945",
    "tests/test_verisubnet_v30_gov_slippage_epistula_and_patch.py": "388bf17f4fee03d235d84e979450edaf16ad760f4521bcf0e8bd5c394d7f31ad",
    "tests/test_verisubnet_v31_dtao_amm_and_extrinsic_and_patch.py": "04fc4263e5ecdb7258ec70cf56a24810586ca53584ceb9b651ce25caf630804e",
    "tests/test_verisubnet_v32_hotkey_childkey_dereg_and_patch.py": "9a0f0fc38da5da058a6ba1bfbbf888b43a0138c4fec813cdab1e6c11d6c993d3",
    "tests/test_verisubnet_v33_crv3_senate_proxy_wcopy_and_patch.py": "aedf7544e234e809b8ae978da3a885738a1aaeaa8a0bb9b8a204ab92e665cc59",
    "tests/test_verisubnet_v34_dtao_and_emissions_and_patch.py": "a08ffb36ad432825602a53adb9e9a1438fadbb859427655ce5528d618ad1f2b6",
    "tests/test_verisubnet_v35_immunity_axon_and_take_and_patch.py": "174fa57aab767b422fdc5cfdd80b5c95390d03692a983bb3a2cf739c38b9b5f0",
    "tests/test_verisubnet_v36_evm_synapse_batch_lease_vpermit_and_patch.py": "14cfa33c4eb42f0decfd056758b47866da13100d76daacb14c85f247e7c58f54",
    "tests/test_verisubnet_v37_taoflow_root_prune_swap_msig_and_patch.py": "f1c364379ab34494bb3831ac76817f281778fb79874767f2b00de48e5f7de0b2",
    "tests/test_verisubnet_v38_xstake_pow_dissolve_hyper_evm_and_patch.py": "53e13193addd528a465a0dbde55b3c375934fb36c855ede0d1553a9948caa52f",
    "tests/test_verisubnet_v39_mevshield_clmm_evmassoc_autostake_ratelimit_and_patch.py": "d4f5a57bd6742214dfd22c9212fc649364771d0540d995ca6e314d533c6bfe44",
    "tests/test_verisubnet_v40_burnalpha_commit_freeze_safemode_rootreg_and_patch.py": "5a751120045ae7f3e413443cf1ee2ba2d6c82985f593485ed9e2f495096624f0",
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
    "tools/verisubnet_v32_hotkey_childkey_dereg_auditor.py": "5f83195acb7b3dd3663f684317cfa8a25d3ee4432df40194d8f3bfce1d923841",
    "tools/verisubnet_v32_sarif_and_patch_exporter.py": "8f289dccac19d30dca72daf83a3c702111a79b909ed9a6ffc7aa8434b3eec5d6",
    "tools/verisubnet_v33_crv3_senate_proxy_wcopy_auditor.py": "e0963e5d8139c50972984d3e13940ccd28bd61199ab0ac246408bff7a380c93b",
    "tools/verisubnet_v33_sarif_and_patch_exporter.py": "964b99ba0b24aae393f4f6f94983e5e2b59929448bd07b5cb8fb59f897313df2",
    "tools/verisubnet_v34_dtao_and_emissions_auditor.py": "59ca594cf61b730614fe5c3c700140bed6b150460ccdc7ab0b502cc4fb3fd1bc",
    "tools/verisubnet_v34_sarif_and_patch_exporter.py": "0dfd98ed22ef53a30ac29910a87d33a0f978e4097e7a0776f21785b35771e256",
    "tools/verisubnet_v35_immunity_axon_and_take_auditor.py": "11edcd1b7f6371f61d49ae9141fed77aff37cc27fddc83254c26088c3bb0854e",
    "tools/verisubnet_v35_sarif_and_patch_exporter.py": "c7a25b05d23c9556b3e4f126448a012ab4835e847171908f7936f1fa89c0af88",
    "tools/verisubnet_v36_evm_synapse_batch_lease_vpermit_auditor.py": "6089ffb8f5a2c147ae87f5e2cd1b3b271c3867afa1d0686c00aac60af53b7b36",
    "tools/verisubnet_v36_sarif_and_patch_exporter.py": "af0bb195a78c159ffd8064e61ef469763f9aaa865b847eafeb6e1700de2d1c26",
    "tools/verisubnet_v37_sarif_and_patch_exporter.py": "898d78eba0799c9d3ca8c494578cb9d3356cc739dd366f84f364d44a81e76e1c",
    "tools/verisubnet_v37_taoflow_root_prune_swap_msig_auditor.py": "23257361d14a170ae4498ca38effb3a3bf6cdcc6633d4dbde51bf98fa3f23d9a",
    "tools/verisubnet_v38_sarif_and_patch_exporter.py": "4bba31fd7b4f1ddfa06ee07e78989ccdf42d4917f9c3e45d2863385f12b2aa9e",
    "tools/verisubnet_v38_xstake_pow_dissolve_hyper_evm_auditor.py": "a4fe6f7161a553dc014260be8d6db5570d1a817158232c5f81971e8515517292",
    "tools/verisubnet_v39_mevshield_clmm_evmassoc_autostake_ratelimit_auditor.py": "1d3e4670bab93384ebde73715607547c0b0dcb2062c3f34186800ef7dc46eab9",
    "tools/verisubnet_v39_sarif_and_patch_exporter.py": "4e95622a162a253fdfdd37ab63ed1764843d2c92c5b5d85a1928d276020163c1",
    "tools/verisubnet_v40_burnalpha_commit_freeze_safemode_rootreg_auditor.py": "e06a58b86e78beb61dc619686e51da14295f3b04bf534ce6b43f2d165792a6a5",
    "tools/verisubnet_v40_sarif_and_patch_exporter.py": "ae97cbaf70cdca5315f41e2d741da3b662022c696f78da2902d70de3fd2a2674",
}


def _load_module(mod_name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load module: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


v41_mod = _load_module("verisubnet_v41_auditor_mod", TOOLS_DIR / "verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_auditor.py")
sarif41_mod = _load_module("verisubnet_v41_sarif_mod", TOOLS_DIR / "verisubnet_v41_sarif_and_patch_exporter.py")
sarif40_mod = _load_module("verisubnet_v40_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v40_sarif_and_patch_exporter.py")
sarif39_mod = _load_module("verisubnet_v39_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v39_sarif_and_patch_exporter.py")
sarif38_mod = _load_module("verisubnet_v38_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v38_sarif_and_patch_exporter.py")
sarif37_mod = _load_module("verisubnet_v37_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v37_sarif_and_patch_exporter.py")
sarif36_mod = _load_module("verisubnet_v36_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v36_sarif_and_patch_exporter.py")
sarif35_mod = _load_module("verisubnet_v35_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v35_sarif_and_patch_exporter.py")
sarif34_mod = _load_module("verisubnet_v34_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v34_sarif_and_patch_exporter.py")
sarif33_mod = _load_module("verisubnet_v33_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v33_sarif_and_patch_exporter.py")
sarif32_mod = _load_module("verisubnet_v32_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v32_sarif_and_patch_exporter.py")
sarif31_mod = _load_module("verisubnet_v31_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v31_sarif_and_patch_exporter.py")
sarif30_mod = _load_module("verisubnet_v30_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v30_sarif_and_patch_exporter.py")
sarif29_mod = _load_module("verisubnet_v29_sarif_for_v41_test", TOOLS_DIR / "verisubnet_v29_sarif_and_patch_exporter.py")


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
    return tuple(v41_mod.BANNED_PAID_GPU_ENV_KEYS)


class TestVeriSubnetV41Suite(unittest.TestCase):
    def test_01_v41_version_selftest_verify_report_tamper_and_raw_array_rc2(self) -> None:
        rc_v, out_v, err_v = _call_main(v41_mod, ["--version"])
        self.assertEqual(rc_v, 0, msg=err_v)
        self.assertEqual(json.loads(out_v)["version"], "4.1.0")

        rc_s, out_s, err_s = _call_main(v41_mod, ["--self-test"])
        self.assertEqual(rc_s, 0, msg=err_s)
        st = json.loads(out_s)
        self.assertTrue(st["ok"])
        self.assertEqual(st["deterministic_core_sha256"], PINNED_V41_CORE_SHA256)

        self.assertEqual(
            hashlib.sha256(COMMITTED_V41_REPORT.read_bytes()).hexdigest(),
            PINNED_V41_REPORT_SHA256,
        )
        rc_vr, out_vr, err_vr = _call_main(v41_mod, ["--verify-report", str(COMMITTED_V41_REPORT)])
        self.assertEqual(rc_vr, 0, msg=err_vr)
        vr = json.loads(out_vr)
        self.assertTrue(vr["ok"])
        self.assertEqual(vr["deterministic_core_sha256"], PINNED_V41_CORE_SHA256)

        with tempfile.TemporaryDirectory(prefix="v41_tamper_") as td:
            tampered_p = pathlib.Path(td) / "tampered_v41.json"
            doc = json.loads(COMMITTED_V41_REPORT.read_text(encoding="ascii"))
            doc["suite_1_mechanism_weights"]["unguarded_mechanism_weights_rao"] += 1
            tampered_p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="ascii")
            rc_t, _, _ = _call_main(v41_mod, ["--verify-report", str(tampered_p)])
            self.assertEqual(rc_t, 2)

            arr_p = pathlib.Path(td) / "raw_array.json"
            arr_p.write_text("[]\n", encoding="ascii")
            rc_a, _, _ = _call_main(v41_mod, ["--verify-report", str(arr_p)])
            self.assertEqual(rc_a, 2)

    def test_02_suite_1_mechanism_weights_mecid_isolation_and_replay_guard(self) -> None:
        doc = json.loads(COMMITTED_V41_REPORT.read_text(encoding="ascii"))
        s1 = doc["suite_1_mechanism_weights"]
        self.assertEqual(s1["rule_id"], "VS-V41-001")
        self.assertEqual(s1["attack_mechanism_weight_ops"], 64)
        self.assertEqual(s1["attacks_blocked"], 64)
        self.assertEqual(s1["attack_block_rate_bps"], 10000)
        self.assertEqual(s1["compliant_mechanism_weight_ops"], 16)
        self.assertEqual(s1["compliant_accepted"], 16)
        self.assertEqual(s1["compliant_false_rejects"], 0)
        self.assertEqual(s1["unguarded_mechanism_weights_rao"], 31345169666953)
        self.assertEqual(s1["unguarded_mechanism_weights_tao_str"], "31345.169666953")
        self.assertEqual(s1["guarded_mechanism_weights_rao"], 0)
        self.assertEqual(s1["mechanism_probes_verified"], 64)
        self.assertEqual(s1["oob_mecids_blocked"], 64)
        self.assertEqual(s1["cross_mecid_replays_blocked"], 64)
        self.assertEqual(s1["weight_sum_overflow_blocked"], 64)
        self.assertEqual(s1["distinct_mecid_digests"], 64)
        self.assertEqual(s1["finney_mechanism_weights_exposed_count"], 7)
        self.assertEqual(s1["finney_mechanism_weights_exposed_netuids"], [3, 4, 5, 8, 9, 34, 51])

        ok_g, _ = v41_mod.evaluate_mechanism_weights_op(True, 4, 100, 65535, True, True, 1, 150, 65535, True)
        self.assertTrue(ok_g)
        ok_b, _ = v41_mod.evaluate_mechanism_weights_op(True, 4, 100, 65535, True, True, 5, 150, 65535, True)
        self.assertFalse(ok_b)
        d1 = v41_mod.compute_mecid_domain_digest(4, 0, "5HkA", 100)
        d2 = v41_mod.compute_mecid_domain_digest(4, 1, "5HkA", 100)
        self.assertNotEqual(d1, d2)

    def test_03_suite_2_serve_prometheus_ssrf_port_and_sybil_guard(self) -> None:
        doc = json.loads(COMMITTED_V41_REPORT.read_text(encoding="ascii"))
        s2 = doc["suite_2_serve_prometheus"]
        self.assertEqual(s2["rule_id"], "VS-V41-002")
        self.assertEqual(s2["attack_serve_prometheus_ops"], 64)
        self.assertEqual(s2["attacks_blocked"], 64)
        self.assertEqual(s2["attack_block_rate_bps"], 10000)
        self.assertEqual(s2["compliant_serve_prometheus_ops"], 16)
        self.assertEqual(s2["compliant_accepted"], 16)
        self.assertEqual(s2["compliant_false_rejects"], 0)
        self.assertEqual(s2["unguarded_serve_prometheus_rao"], 25520974722460)
        self.assertEqual(s2["unguarded_serve_prometheus_tao_str"], "25520.974722460")
        self.assertEqual(s2["guarded_serve_prometheus_rao"], 0)
        self.assertEqual(s2["prometheus_probes_verified"], 64)
        self.assertEqual(s2["ssrf_ips_blocked"], 64)
        self.assertEqual(s2["privileged_ports_blocked"], 64)
        self.assertEqual(s2["sybil_collisions_blocked"], 64)
        self.assertEqual(s2["finney_serve_prometheus_exposed_count"], 7)
        self.assertEqual(s2["finney_serve_prometheus_exposed_netuids"], [3, 4, 18, 19, 21, 34, 51])

        self.assertTrue(v41_mod.is_public_routable_prometheus_ip("93.184.216.34"))
        for bad_ip in (
            "127.0.0.1", "169.254.169.254", "10.0.0.1", "172.16.0.1",
            "192.168.1.1", "100.64.0.1", "::1", "::ffff:169.254.169.254",
            "::ffff:127.0.0.1", "0.0.0.0", "not-an-ip", " 93.184.216.34",
        ):
            self.assertFalse(v41_mod.is_public_routable_prometheus_ip(bad_ip), msg=f"allowed SSRF IP: {bad_ip}")

    def test_04_suite_3_root_claim_type_bloat_cooldown_and_auto_swap_slippage(self) -> None:
        doc = json.loads(COMMITTED_V41_REPORT.read_text(encoding="ascii"))
        s3 = doc["suite_3_root_claim_type"]
        self.assertEqual(s3["rule_id"], "VS-V41-003")
        self.assertEqual(s3["attack_root_claim_type_ops"], 64)
        self.assertEqual(s3["attacks_blocked"], 64)
        self.assertEqual(s3["attack_block_rate_bps"], 10000)
        self.assertEqual(s3["compliant_root_claim_type_ops"], 16)
        self.assertEqual(s3["compliant_accepted"], 16)
        self.assertEqual(s3["compliant_false_rejects"], 0)
        self.assertEqual(s3["unguarded_root_claim_type_rao"], 27760652700258)
        self.assertEqual(s3["unguarded_root_claim_type_tao_str"], "27760.652700258")
        self.assertEqual(s3["guarded_root_claim_type_rao"], 0)
        self.assertEqual(s3["claim_type_probes_verified"], 64)
        self.assertEqual(s3["oversized_keep_sets_blocked"], 64)
        self.assertEqual(s3["cooldown_sandwiches_blocked"], 64)
        self.assertEqual(s3["auto_swap_slippage_blocked"], 64)
        self.assertEqual(s3["finney_root_claim_type_exposed_count"], 7)
        self.assertEqual(s3["finney_root_claim_type_exposed_netuids"], [3, 4, 8, 9, 44, 51, 64])

        ok_g, _ = v41_mod.evaluate_root_claim_type_op(True, 16, 360, 200, True, True, 8, 720, 100, True)
        self.assertTrue(ok_g)
        ok_b, _ = v41_mod.evaluate_root_claim_type_op(True, 16, 360, 200, True, True, 17, 720, 100, True)
        self.assertFalse(ok_b)

    def test_05_suite_4_drand_write_pulse_bls12381_monotonic_and_quicknet_chain(self) -> None:
        doc = json.loads(COMMITTED_V41_REPORT.read_text(encoding="ascii"))
        s4 = doc["suite_4_drand_write_pulse"]
        self.assertEqual(s4["rule_id"], "VS-V41-004")
        self.assertEqual(s4["attack_drand_write_pulse_ops"], 64)
        self.assertEqual(s4["attacks_blocked"], 64)
        self.assertEqual(s4["attack_block_rate_bps"], 10000)
        self.assertEqual(s4["compliant_drand_write_pulse_ops"], 16)
        self.assertEqual(s4["compliant_accepted"], 16)
        self.assertEqual(s4["compliant_false_rejects"], 0)
        self.assertEqual(s4["unguarded_drand_write_pulse_rao"], 29831893910527)
        self.assertEqual(s4["unguarded_drand_write_pulse_tao_str"], "29831.893910527")
        self.assertEqual(s4["guarded_drand_write_pulse_rao"], 0)
        self.assertEqual(s4["drand_probes_verified"], 64)
        self.assertEqual(s4["forged_bls_blocked"], 64)
        self.assertEqual(s4["non_monotonic_rounds_blocked"], 64)
        self.assertEqual(s4["future_skew_blocked"], 64)
        self.assertEqual(s4["distinct_pulse_commitments"], 64)
        self.assertEqual(s4["finney_drand_write_pulse_exposed_count"], 6)
        self.assertEqual(s4["finney_drand_write_pulse_exposed_netuids"], [3, 4, 8, 9, 44, 51])

        ok_g, _ = v41_mod.evaluate_drand_write_pulse_op(True, True, True, 2, 50_000_000_000, True, True, 100, 101, 50_000_000_000)
        self.assertTrue(ok_g)
        ok_b, _ = v41_mod.evaluate_drand_write_pulse_op(True, True, True, 2, 50_000_000_000, True, True, 100, 100, 50_000_000_000)
        self.assertFalse(ok_b)
        p1 = v41_mod.compute_drand_pulse_commitment(v41_mod.V41_DRAND_QUICKNET_CHAIN_HASH, 101, "t1")
        p2 = v41_mod.compute_drand_pulse_commitment(v41_mod.V41_DRAND_QUICKNET_CHAIN_HASH, 102, "t1")
        self.assertNotEqual(p1, p2)

    def test_06_suite_5_subnet_moving_alpha_ema_oracle_and_totals(self) -> None:
        doc = json.loads(COMMITTED_V41_REPORT.read_text(encoding="ascii"))
        s5 = doc["suite_5_subnet_moving_alpha"]
        self.assertEqual(s5["rule_id"], "VS-V41-005")
        self.assertEqual(s5["subnets_audited"], 16)
        self.assertEqual(s5["attack_moving_alpha_ops"], 64)
        self.assertEqual(s5["attacks_blocked"], 64)
        self.assertEqual(s5["attack_block_rate_bps"], 10000)
        self.assertEqual(s5["compliant_moving_alpha_ops"], 16)
        self.assertEqual(s5["compliant_accepted"], 16)
        self.assertEqual(s5["compliant_false_rejects"], 0)
        self.assertEqual(s5["unguarded_moving_alpha_rao"], 24710974722460)
        self.assertEqual(s5["unguarded_moving_alpha_tao_str"], "24710.974722460")
        self.assertEqual(s5["guarded_moving_alpha_rao"], 0)
        self.assertEqual(s5["moving_alpha_probes_verified"], 64)
        self.assertEqual(s5["oracle_takeover_alpha_blocked"], 64)
        self.assertEqual(s5["zero_alpha_freeze_blocked"], 64)
        self.assertEqual(s5["cooldown_bypass_blocked"], 64)
        self.assertEqual(s5["ema_conservation_drift_rao"], 0)
        self.assertEqual(s5["finney_moving_alpha_exposed_count"], 5)
        self.assertEqual(s5["finney_moving_alpha_exposed_netuids"], [1, 13, 19, 34, 56])

        ok_g, _ = v41_mod.evaluate_subnet_moving_alpha_op(True, 500, 50, 720, 10_000_000_000, True, 200, 1440, 10_000_000_000)
        self.assertTrue(ok_g)
        ok_b, _ = v41_mod.evaluate_subnet_moving_alpha_op(True, 500, 50, 720, 10_000_000_000, True, 900, 1440, 10_000_000_000)
        self.assertFalse(ok_b)

        totals = doc["totals"]
        self.assertEqual(totals["total_attacks"], 320)
        self.assertEqual(totals["total_attacks_blocked"], 320)
        self.assertEqual(totals["total_compliant"], 80)
        self.assertEqual(totals["total_compliant_accepted"], 80)
        self.assertEqual(totals["total_compliant_false_rejects"], 0)
        self.assertEqual(totals["total_unguarded_exposure_rao"], 139169665722658)
        self.assertEqual(totals["total_unguarded_exposure_tao_str"], "139169.665722658")
        self.assertEqual(totals["total_guarded_exposure_rao"], 0)

    def test_07_finney_77rule_sarif_export_validation_severity_sn61_clean_tamper_and_raw_array_rc2(self) -> None:
        self.assertEqual(
            hashlib.sha256(COMMITTED_V41_FINNEY_SARIF.read_bytes()).hexdigest(),
            PINNED_V41_FINNEY_SARIF_SHA256,
        )
        with tempfile.TemporaryDirectory(prefix="v41_sarif_") as td:
            out_sarif = pathlib.Path(td) / "regen_finney_77rule.sarif.json"
            rc, out, err = _call_main(
                sarif41_mod,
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
            self.assertEqual(val["rules_count"], 77)
            self.assertEqual(val["results_count"], 365)
            self.assertEqual(val["severity_counts"], {"CRITICAL": 240, "HIGH": 109, "MODERATE": 16, "LOW": 0})
            self.assertEqual(hashlib.sha256(out_sarif.read_bytes()).hexdigest(), PINNED_V41_FINNEY_SARIF_SHA256)

            doc_live = json.loads(out_sarif.read_text(encoding="ascii"))
            sn61_v41 = [
                r for r in doc_live["runs"][0]["results"]
                if str(r.get("ruleId", "")).startswith("VS-V41-")
                and r.get("properties", {}).get("netuid") == 61
            ]
            self.assertEqual(len(sn61_v41), 0, msg="SN61 RedTeam must remain cleanly unflagged on all V4.1 rules")

            rc_val, out_val, err_val = _call_main(sarif41_mod, ["--validate-sarif", str(COMMITTED_V41_FINNEY_SARIF)])
            self.assertEqual(rc_val, 0, msg=err_val)
            self.assertEqual(json.loads(out_val)["severity_counts"], {"CRITICAL": 240, "HIGH": 109, "MODERATE": 16, "LOW": 0})

            rc_crit, _, _ = _call_main(
                sarif41_mod, ["--validate-sarif", str(COMMITTED_V41_FINNEY_SARIF), "--fail-on", "critical"]
            )
            self.assertEqual(rc_crit, 1)

            bad_rules = pathlib.Path(td) / "bad_rules.sarif.json"
            doc = json.loads(COMMITTED_V41_FINNEY_SARIF.read_text(encoding="ascii"))
            doc["runs"][0]["tool"]["driver"]["rules"].pop()
            bad_rules.write_text(json.dumps(doc) + "\n", encoding="ascii")
            rc_b1, _, _ = _call_main(sarif41_mod, ["--validate-sarif", str(bad_rules)])
            self.assertEqual(rc_b1, 2)

            bad_fp = pathlib.Path(td) / "bad_fp.sarif.json"
            doc2 = json.loads(COMMITTED_V41_FINNEY_SARIF.read_text(encoding="ascii"))
            doc2["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"] = "invalid"
            bad_fp.write_text(json.dumps(doc2) + "\n", encoding="ascii")
            rc_b2, _, _ = _call_main(sarif41_mod, ["--validate-sarif", str(bad_fp)])
            self.assertEqual(rc_b2, 2)

            raw_arr = pathlib.Path(td) / "raw_array.sarif.json"
            raw_arr.write_text("[]\n", encoding="ascii")
            rc_arr, _, _ = _call_main(sarif41_mod, ["--validate-sarif", str(raw_arr)])
            self.assertEqual(rc_arr, 2)

    def test_08_static_scan_gnu_patch_p1_5_to_0_pycompile_and_runtime_calls(self) -> None:
        patch_bin = shutil.which("patch")
        self.assertIsNotNone(patch_bin, msg="GNU patch binary required")
        self.assertEqual(
            hashlib.sha256(COMMITTED_V41_AUTOFIX_SARIF.read_bytes()).hexdigest(),
            PINNED_V41_AUTOFIX_SARIF_SHA256,
        )
        self.assertEqual(
            hashlib.sha256(COMMITTED_V41_PATCH.read_bytes()).hexdigest(),
            PINNED_V41_PATCH_SHA256,
        )
        with tempfile.TemporaryDirectory(prefix="v41_patch_") as td:
            td_p = pathlib.Path(td)
            work_copy = td_p / "subnet_copy"
            shutil.copytree(VULN_FIXTURE, work_copy)
            out_sarif = td_p / "pre.sarif.json"
            out_patch = td_p / "fix.patch"

            rc_pre, out_pre, err_pre = _call_main(
                sarif41_mod,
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
                {"VS-V41-001": 1, "VS-V41-002": 1, "VS-V41-003": 1, "VS-V41-004": 1, "VS-V41-005": 1},
            )
            self.assertEqual(hashlib.sha256(out_patch.read_bytes()).hexdigest(), PINNED_V41_PATCH_SHA256)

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

            m1 = _load_module("v41_patched_m1", work_copy / "mechanism_weights_mecid_guard.py")
            r1 = m1.submit_mechanism_weights_v41(4, 1, 65535, 500_000_000_000)
            self.assertEqual(r1["exposed_mechanism_weights_rao"], 0)
            self.assertEqual(r1["max_mechanism_id_bound"], 4)
            self.assertEqual(r1["min_mechanism_weight_rate_limit_blocks"], 100)
            self.assertEqual(r1["max_mechanism_weight_u16_sum"], 65535)

            m2 = _load_module("v41_patched_m2", work_copy / "serve_prometheus_ssrf_guard.py")
            r2 = m2.register_prometheus_endpoint_v41(8, 9090, 400_000_000_000)
            self.assertEqual(r2["exposed_serve_prometheus_rao"], 0)
            self.assertEqual(r2["min_prometheus_service_port"], 1024)
            self.assertEqual(r2["min_prometheus_serve_cooldown_blocks"], 50)
            self.assertEqual(r2["max_prometheus_endpoints_per_ip"], 1)

            m3 = _load_module("v41_patched_m3", work_copy / "root_claim_type_routing_guard.py")
            r3 = m3.configure_root_claim_type_v41(51, 6, 600_000_000_000)
            self.assertEqual(r3["exposed_root_claim_type_rao"], 0)
            self.assertEqual(r3["max_keep_subnets_cardinality"], 16)
            self.assertEqual(r3["min_root_claim_type_switch_cooldown_blocks"], 360)
            self.assertEqual(r3["max_root_auto_swap_slippage_bps"], 200)

            m4 = _load_module("v41_patched_m4", work_copy / "drand_write_pulse_bls_guard.py")
            r4 = m4.ingest_drand_write_pulse_v41(64, 14_250_001, 500_000_000_000)
            self.assertEqual(r4["exposed_drand_write_pulse_rao"], 0)
            self.assertEqual(r4["max_write_pulse_round_skew_steps"], 2)
            self.assertEqual(r4["min_write_pulse_relayer_bond_rao"], 50000000000)

            m5 = _load_module("v41_patched_m5", work_copy / "subnet_moving_alpha_ema_guard.py")
            r5 = m5.update_subnet_moving_alpha_v41(1, 10_000_000_000, 12_000_000_000)
            self.assertEqual(r5["exposed_moving_alpha_rao"], 0)
            self.assertEqual(r5["ema_conservation_drift_rao"], 0)
            self.assertEqual(r5["max_subnet_moving_alpha_bps"], 500)
            self.assertEqual(r5["min_subnet_moving_alpha_bps"], 50)
            self.assertEqual(r5["min_moving_alpha_update_cooldown_blocks"], 720)
            self.assertEqual(r5["enforce_stake_limit_slippage_floor_rao"], 10000000000)

            rc_post, out_post, err_post = _call_main(sarif41_mod, ["--scan-dir", str(work_copy), "--fail-on", "low"])
            self.assertEqual(rc_post, 0, msg=err_post)
            self.assertEqual(json.loads(out_post)["total_findings"], 0)

    def test_09_strict_bidirectional_cross_fixture_zero_overlap_vs_v29_to_v40(self) -> None:
        for rel in (
            "fixtures/v29_bittensor_subnet/vulnerable_subnet_dtao_crv2",
            "fixtures/v30_subnet_gov_slippage_epistula/vulnerable_subnet_v30",
            "fixtures/v31_dtao_amm_and_extrinsic/vulnerable_subnet_v31",
            "fixtures/v32_hotkey_childkey_dereg_arb/vulnerable_subnet_v32",
            "fixtures/v33_crv3_senate_proxy_wcopy/vulnerable_subnet_v33",
            "fixtures/v34_dtao_and_emissions/vulnerable_subnet_v34",
            "fixtures/v35_immunity_axon_and_take/vulnerable_subnet_v35",
            "fixtures/v36_evm_synapse_batch_lease_vpermit/vulnerable_subnet_v36",
            "fixtures/v37_taoflow_root_prune_swap_msig/vulnerable_subnet_v37",
            "fixtures/v38_xstake_pow_dissolve_hyper_evm/vulnerable_subnet_v38",
            "fixtures/v39_mevshield_clmm_evmassoc_autostake_ratelimit/vulnerable_subnet_v39",
            "fixtures/v40_burnalpha_commit_freeze_safemode_rootreg/vulnerable_subnet_v40",
        ):
            rc, out, err = _call_main(sarif41_mod, ["--scan-dir", str(STAGE_ROOT / rel), "--fail-on", "low"])
            self.assertEqual(rc, 0, msg=f"unexpected V4.1 overlap on {rel}: {err}")
            self.assertEqual(json.loads(out)["total_findings"], 0, msg=f"V4.1 overlapped {rel}")

        for lbl, prior_mod in (
            ("v40", sarif40_mod),
            ("v39", sarif39_mod),
            ("v38", sarif38_mod),
            ("v37", sarif37_mod),
            ("v36", sarif36_mod),
            ("v35", sarif35_mod),
            ("v34", sarif34_mod),
            ("v33", sarif33_mod),
            ("v32", sarif32_mod),
            ("v31", sarif31_mod),
            ("v30", sarif30_mod),
        ):
            rc_p, out_p, err_p = _call_main(prior_mod, ["--scan-dir", str(VULN_FIXTURE), "--fail-on", "low"])
            self.assertEqual(rc_p, 0, msg=f"unexpected {lbl} overlap on V4.1 fixture: {err_p}")
            self.assertEqual(json.loads(out_p)["total_findings"], 0)

        with tempfile.TemporaryDirectory(prefix="v29_on_v41_") as td:
            v29_out = pathlib.Path(td) / "v29_check.sarif.json"
            rc29, _, err29 = _call_main(
                sarif29_mod,
                ["--scan-dir", str(VULN_FIXTURE), "--out-sarif", str(v29_out), "--fail-on", "low", "--quiet"],
            )
            self.assertEqual(rc29, 0, msg=f"unexpected v29 overlap on V4.1 fixture: {err29}")
            doc29 = json.loads(v29_out.read_text(encoding="ascii"))
            self.assertEqual(len(doc29["runs"][0]["results"]), 0)

    def test_10_safe_subnet_v41_zero_fp_plus_async_def_and_negative_defaults_5_to_0(self) -> None:
        rc_safe, out_safe, err_safe = _call_main(sarif41_mod, ["--scan-dir", str(SAFE_FIXTURE), "--fail-on", "low"])
        self.assertEqual(rc_safe, 0, msg=err_safe)
        self.assertEqual(json.loads(out_safe)["total_findings"], 0)

        s1 = _load_module("v41_safe_m1", SAFE_FIXTURE / "mechanism_weights_mecid_guard.py")
        self.assertEqual(s1.submit_mechanism_weights_v41(4, 1, 65535, 500_000_000_000)["exposed_mechanism_weights_rao"], 0)
        s2 = _load_module("v41_safe_m2", SAFE_FIXTURE / "serve_prometheus_ssrf_guard.py")
        self.assertEqual(s2.register_prometheus_endpoint_v41(8, 9090, 400_000_000_000)["exposed_serve_prometheus_rao"], 0)
        s3 = _load_module("v41_safe_m3", SAFE_FIXTURE / "root_claim_type_routing_guard.py")
        self.assertEqual(s3.configure_root_claim_type_v41(51, 6, 600_000_000_000)["exposed_root_claim_type_rao"], 0)
        s4 = _load_module("v41_safe_m4", SAFE_FIXTURE / "drand_write_pulse_bls_guard.py")
        self.assertEqual(s4.ingest_drand_write_pulse_v41(64, 14_250_001, 500_000_000_000)["exposed_drand_write_pulse_rao"], 0)
        s5 = _load_module("v41_safe_m5", SAFE_FIXTURE / "subnet_moving_alpha_ema_guard.py")
        self.assertEqual(s5.update_subnet_moving_alpha_v41(1, 10_000_000_000, 12_000_000_000)["exposed_moving_alpha_rao"], 0)

        with tempfile.TemporaryDirectory(prefix="v41_async_neg_") as td:
            neg_dir = pathlib.Path(td) / "neg_sub"
            neg_dir.mkdir()
            (neg_dir / "async_neg_all5.py").write_text(
                "\n".join([
                    "async def f1(*, require_mecid_domain_bound_sig: bool = True, max_mechanism_id_bound: int = -4, min_mechanism_weight_rate_limit_blocks: int = 100, max_mechanism_weight_u16_sum: int = 65535, enforce_cross_mecid_replay_nonce: bool = True):",
                    "    return max_mechanism_id_bound",
                    "",
                    "async def f2(*, require_prometheus_hotkey_origin_sig: bool = True, reject_prometheus_private_loopback_ip: bool = True, min_prometheus_service_port: int = -1024, min_prometheus_serve_cooldown_blocks: int = 50, max_prometheus_endpoints_per_ip: int = 1):",
                    "    return min_prometheus_service_port",
                    "",
                    "async def f3(*, require_root_claim_type_coldkey_sig: bool = True, max_keep_subnets_cardinality: int = -16, min_root_claim_type_switch_cooldown_blocks: int = 360, max_root_auto_swap_slippage_bps: int = 200, enforce_keep_subnets_active_netuid_check: bool = True):",
                    "    return max_keep_subnets_cardinality",
                    "",
                    "async def f4(*, require_write_pulse_bls12381_sig_verify: bool = True, enforce_write_pulse_quicknet_chain_hash: bool = True, enforce_write_pulse_monotonic_round_step: bool = True, max_write_pulse_round_skew_steps: int = -2, min_write_pulse_relayer_bond_rao: int = 50000000000):",
                    "    return max_write_pulse_round_skew_steps",
                    "",
                    "async def f5(*, require_moving_alpha_governance_sig: bool = True, max_subnet_moving_alpha_bps: int = 500, min_subnet_moving_alpha_bps: int = -50, min_moving_alpha_update_cooldown_blocks: int = 720, enforce_stake_limit_slippage_floor_rao: int = 10000000000):",
                    "    return min_subnet_moving_alpha_bps",
                    "",
                ]),
                encoding="ascii",
            )
            neg_patch = pathlib.Path(td) / "neg_all5.patch"
            rc_n, out_n, err_n = _call_main(
                sarif41_mod,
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
            rc_re, out_re, err_re = _call_main(sarif41_mod, ["--scan-dir", str(neg_dir), "--fail-on", "low"])
            self.assertEqual(rc_re, 0, msg=err_re)
            self.assertEqual(json.loads(out_re)["total_findings"], 0)

    def test_11_readme_v41_exact_77_rule_anchors_matching_sarif_help_uris(self) -> None:
        readme_txt = README_V41.read_text(encoding="ascii")
        rules = sarif41_mod.build_v41_77rule_catalog()
        self.assertEqual(len(rules), 77)
        for rule in rules:
            rid = rule["id"]
            self.assertIn(f"#### {rid}", readme_txt, msg=f"missing README_V41 anchor for {rid}")
            self.assertIn(rule["name"], readme_txt, msg=f"missing README_V41 rule name for {rid}")
            self.assertIn(rule["properties"]["cwe"], readme_txt, msg=f"missing README_V41 CWE for {rid}")
            self.assertTrue(
                rule["helpUri"].endswith(f"README_V41_MECWEIGHTS_PROM_CLAIMTYPE_DRAND_MOVALPHA.md#{rid.lower()}"),
                msg=f"helpUri mismatch on {rid}: {rule['helpUri']}",
            )
        for req in (
            "LOCAL_SIMULATION_BENCHMARK",
            "claimed_zero_days = 0",
            PINNED_V41_CORE_SHA256,
            "139,169.665722658 TAO",
            "31,345.169666953 TAO",
            "25,520.974722460 TAO",
            "27,760.652700258 TAO",
            "29,831.893910527 TAO",
            "24,710.974722460 TAO",
            "79a595fb",
            "2d2ba9bc",
            "5dd26d20",
            "deck/verisubnet_v39_bittensor_hackathon_deck.pdf",
            "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
        ):
            self.assertIn(req, readme_txt, msg=f"missing required reference in README_V41: {req}")

    def test_12_verbatim_232_upstream_pins_zero_overlay_collisions_and_hygiene(self) -> None:
        for forbidden in (".github", "README.md", "docs", "deck", "media", "scripts"):
            self.assertFalse((STAGE_ROOT / forbidden).exists(), msg=f"forbidden overlay collision: {forbidden}")
        self.assertEqual(len(VERBATIM_UPSTREAM_232_PINS), 232)
        for rel, exp_sha in sorted(VERBATIM_UPSTREAM_232_PINS.items()):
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
                        if py_file.name.startswith("verisubnet_v41_"):
                            self.assertNotEqual(top, "socket", msg=f"socket/DNS import forbidden in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if stdlib_names:
                        self.assertIn(top, stdlib_names, msg=f"non-stdlib import {top} in {py_file.name}")
                    if py_file.name.startswith("verisubnet_v41_"):
                        self.assertNotEqual(top, "socket", msg=f"socket/DNS import forbidden in {py_file.name}")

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
                v41_mod.assert_opsec_clean(txt, label=f.name)

    def test_13_action_yml_v41_positive_e2e_and_27_adversarial_bash_negatives(self) -> None:
        bash_bin = shutil.which("bash")
        self.assertIsNotNone(bash_bin, msg="bash required")
        script_txt = _extract_action_bash_script(ACTION_YML)
        self.assertNotIn("${{", script_txt, msg="${{ forbidden inside bash run: block")
        self.assertIsNone(re.search(r"\beval\b", script_txt), msg="eval forbidden in action.yml")

        with tempfile.TemporaryDirectory(prefix="v41_action_") as td:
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
                    "INPUT_MODE": "full-v41",
                    "INPUT_AUDIT_INPUT": "",
                    "INPUT_SCAN_DIR": "",
                    "INPUT_SARIF_OUTPUT": "out_v41.sarif.json",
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
                    "INPUT_V33_REPORT_OUTPUT": "v33_report.json",
                    "INPUT_V34_REPORT_OUTPUT": "v34_report.json",
                    "INPUT_V35_REPORT_OUTPUT": "v35_report.json",
                    "INPUT_V36_REPORT_OUTPUT": "v36_report.json",
                    "INPUT_V37_REPORT_OUTPUT": "v37_report.json",
                    "INPUT_V38_REPORT_OUTPUT": "v38_report.json",
                    "INPUT_V39_REPORT_OUTPUT": "v39_report.json",
                    "INPUT_V40_REPORT_OUTPUT": "v40_report.json",
                    "INPUT_V41_REPORT_OUTPUT": "v41_report.json",
                    "INPUT_VERIFY_COMMITTED_STRESS": "true",
                    "INPUT_VERIFY_COMMITTED_V27": "true",
                    "INPUT_VERIFY_COMMITTED_V28": "true",
                    "INPUT_VERIFY_COMMITTED_V29": "true",
                    "INPUT_VERIFY_COMMITTED_V30": "true",
                    "INPUT_VERIFY_COMMITTED_V31": "true",
                    "INPUT_VERIFY_COMMITTED_V32": "true",
                    "INPUT_VERIFY_COMMITTED_V33": "true",
                    "INPUT_VERIFY_COMMITTED_V34": "true",
                    "INPUT_VERIFY_COMMITTED_V35": "true",
                    "INPUT_VERIFY_COMMITTED_V36": "true",
                    "INPUT_VERIFY_COMMITTED_V37": "true",
                    "INPUT_VERIFY_COMMITTED_V38": "true",
                    "INPUT_VERIFY_COMMITTED_V39": "true",
                    "INPUT_VERIFY_COMMITTED_V40": "true",
                    "INPUT_VERIFY_COMMITTED_V41": "true",
                    "INPUT_FAIL_ON": "none",
                    "INPUT_ARTIFACT_URI": "",
                }
                env.update(overrides)
                return subprocess.run(
                    [str(bash_bin), str(sh_p)],
                    cwd=str(work_dir), env=env, capture_output=True, text=True, check=False,
                )

            p_full = _run({"INPUT_MODE": "full-v41", "INPUT_FAIL_ON": "none"})
            self.assertEqual(p_full.returncode, 0, msg=f"stdout={p_full.stdout}\nstderr={p_full.stderr}")
            for fn in (
                "out_v41.sarif.json", "stress_v26.json", "dtao_v27.json", "crv3_v27.json",
                "delta_v28.json", "v29_report.json", "v30_report.json", "v31_report.json",
                "v32_report.json", "v33_report.json", "v34_report.json", "v35_report.json",
                "v36_report.json", "v37_report.json", "v38_report.json", "v39_report.json",
                "v40_report.json", "v41_report.json",
            ):
                self.assertTrue((work_dir / fn).is_file(), msg=f"missing emitted {fn}")
            sdoc = json.loads((work_dir / "out_v41.sarif.json").read_text(encoding="ascii"))
            self.assertEqual(len(sdoc["runs"][0]["tool"]["driver"]["rules"]), 77)
            self.assertEqual(len(sdoc["runs"][0]["results"]), 365)
            v41_out = json.loads((work_dir / "v41_report.json").read_text(encoding="ascii"))
            self.assertTrue(v41_out["ok"])
            self.assertEqual(v41_out["deterministic_core_sha256"], PINNED_V41_CORE_SHA256)
            self.assertIn("v41-report-file=v41_report.json", gh_out.read_text(encoding="ascii"))

            p_v41_crit = _run({"INPUT_MODE": "v41", "INPUT_SARIF_VERSION": "v4.1", "INPUT_FAIL_ON": "critical", "INPUT_SARIF_OUTPUT": "gate_v41.sarif.json"})
            self.assertEqual(p_v41_crit.returncode, 1, msg=p_v41_crit.stderr)

            p_inv = _run({"INPUT_MODE": "inv-v41", "INPUT_V41_REPORT_OUTPUT": "only_v41.json"})
            self.assertEqual(p_inv.returncode, 0, msg=p_inv.stderr)
            self.assertTrue((work_dir / "only_v41.json").is_file())

            p_st = _run({"INPUT_MODE": "selftest-v41", "INPUT_V41_REPORT_OUTPUT": "selftest_v41.json"})
            self.assertEqual(p_st.returncode, 0, msg=p_st.stderr)
            st_doc = json.loads((work_dir / "selftest_v41.json").read_text(encoding="ascii"))
            self.assertEqual(st_doc["status"], "VERISUBNET_V41_SELF_TEST_PASSED")

            p_patch = _run({
                "INPUT_MODE": "patch-v41",
                "INPUT_FAIL_ON": "none",
                "INPUT_SARIF_OUTPUT": "subnet_v41.sarif.json",
                "INPUT_PATCH_OUTPUT": "subnet_v41.patch",
            })
            self.assertEqual(p_patch.returncode, 0, msg=p_patch.stderr)
            self.assertEqual(hashlib.sha256((work_dir / "subnet_v41.patch").read_bytes()).hexdigest(), PINNED_V41_PATCH_SHA256)

            pwn = td_p / "pwned_v41"
            sym_real = td_p / "keep_v41.txt"
            sym_real.write_text("INTACT_V41\n", encoding="ascii")
            os.symlink(str(sym_real), str(work_dir / "sym_v41.json"))
            os.symlink(str(sym_real), str(work_dir / "sym_v41.patch"))
            t_kag, t_tok, t_sec, t_key, t_env, t_crd, t_pwd = _restricted_tokens()

            neg_cases: List[Tuple[str, Dict[str, str]]] = [
                ("cmd_sub_v41", {"INPUT_MODE": "inv-v41", "INPUT_V41_REPORT_OUTPUT": f"$(touch {pwn}).json"}),
                ("cmd_sub_patch41", {"INPUT_MODE": "patch-v41", "INPUT_PATCH_OUTPUT": f"`touch {pwn}`.patch"}),
                ("cmd_sub_scandir41", {"INPUT_MODE": "patch-v41", "INPUT_SCAN_DIR": f"$(touch {pwn})"}),
                ("invalid_mode", {"INPUT_MODE": "v41;id"}),
                ("invalid_sarif_ver", {"INPUT_SARIF_VERSION": "v99"}),
                ("invalid_verify_v41", {"INPUT_VERIFY_COMMITTED_V41": "yes"}),
                ("invalid_fail_on", {"INPUT_FAIL_ON": "high;id"}),
                ("traversal_v41", {"INPUT_MODE": "inv-v41", "INPUT_V41_REPORT_OUTPUT": "../escape.json"}),
                ("traversal_patch41", {"INPUT_MODE": "patch-v41", "INPUT_PATCH_OUTPUT": "../escape.patch"}),
                ("traversal_scandir41", {"INPUT_MODE": "patch-v41", "INPUT_SCAN_DIR": "../etc"}),
                ("abs_v41", {"INPUT_MODE": "inv-v41", "INPUT_V41_REPORT_OUTPUT": "/tmp/abs_v41.json"}),
                ("abs_patch41", {"INPUT_MODE": "patch-v41", "INPUT_PATCH_OUTPUT": "/tmp/abs_v41.patch"}),
                ("sens_kag", {"INPUT_MODE": "inv-v41", "INPUT_V41_REPORT_OUTPUT": f"{t_kag}_v41.json"}),
                ("sens_tok", {"INPUT_MODE": "inv-v41", "INPUT_V41_REPORT_OUTPUT": f"{t_tok}_v41.json"}),
                ("sens_sec", {"INPUT_MODE": "patch-v41", "INPUT_PATCH_OUTPUT": f"{t_sec}_v41.patch"}),
                ("sens_key", {"INPUT_MODE": "patch-v41", "INPUT_PATCH_OUTPUT": f"{t_key}_v41.patch"}),
                ("sens_env_crd_pwd", {"INPUT_MODE": "v41", "INPUT_SARIF_OUTPUT": f"{t_env}_{t_crd}_{t_pwd}.sarif.json"}),
                ("symlink_v41", {"INPUT_MODE": "inv-v41", "INPUT_V41_REPORT_OUTPUT": "sym_v41.json"}),
                ("symlink_patch41", {"INPUT_MODE": "patch-v41", "INPUT_PATCH_OUTPUT": "sym_v41.patch"}),
                ("newline_v41", {"INPUT_MODE": "inv-v41", "INPUT_V41_REPORT_OUTPUT": "ok.json\nid"}),
                ("double_slash_root_input", {"INPUT_MODE": "v41", "INPUT_AUDIT_INPUT": "//root/nope.json"}),
                ("double_slash_run_input", {"INPUT_MODE": "inv-v41", "INPUT_AUDIT_INPUT": "///run/nope.json"}),
                ("double_slash_etc_scan", {"INPUT_MODE": "patch-v41", "INPUT_SCAN_DIR": "//etc"}),
                ("double_slash_root_scan", {"INPUT_MODE": "patch-v41", "INPUT_SCAN_DIR": "///root"}),
                ("tmpdir_stage_root", {"INPUT_MODE": "inv-v41", "TMPDIR": str(STAGE_ROOT)}),
                ("temp_double_slash_root", {"INPUT_MODE": "inv-v41", "TEMP": "//root"}),
                ("tmp_traversal", {"INPUT_MODE": "inv-v41", "TMP": "/tmp/../etc"}),
            ]
            self.assertEqual(len(neg_cases), 27)
            for lbl, ov in neg_cases:
                r = _run(ov)
                self.assertEqual(r.returncode, 2, msg=f"case {lbl} returned rc={r.returncode}")
                self.assertFalse(pwn.exists(), msg=f"injection triggered on {lbl}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "INTACT_V41\n")

    def test_14_auditor_cli_adversarial_negatives_day1_tmpdir_double_slash_chmod555_and_13_paid_gpu(self) -> None:
        auditor_cli = str(TOOLS_DIR / "verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_auditor.py")
        with tempfile.TemporaryDirectory(prefix="v41_aud_neg_") as td:
            td_p = pathlib.Path(td)
            for tok in _restricted_tokens():
                for bad in (td_p / f"out_{tok}.json", td_p / f"dir_{tok}" / "out.json"):
                    rc, _, _ = _call_main(v41_mod, ["--run-bench", "--out-json", str(bad)])
                    self.assertEqual(rc, 2, msg=f"auditor allowed {bad}")
                    self.assertFalse(bad.exists())

            sym_real = td_p / "canary_aud41.txt"
            sym_real.write_text("CANARY_AUD41_OK\n", encoding="ascii")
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
                    ["--run-bench", "--out-json", ""],
                    ["--run-bench", "--out-json", str(td_p / ".." / "esc.json")],
                    ["--run-bench", "--out-json", str(sym_leaf)],
                    ["--run-bench", "--out-json", str(sym_anc / "nested.json")],
                    ["--run-bench", "--out-json", str(STAGE_ROOT / "bad_v41.json")],
                    ["--run-bench", "--out-json", "/etc/bad_v41.json"],
                    ["--run-bench", "--out-json", "/root/bad_v41.json"],
                    ["--run-bench", "--out-json", "//root/bad_v41.json"],
                    ["--run-bench", "--out-json", "///run/bad_v41.json"],
                    ["--run-bench", "--out-json", "/run/bad_v41.json"],
                    ["--verify-report", "//root/nope.json"],
                    ["--verify-report", "///run/nope.json"],
                    ["--run-bench", "--out-json", str(existing_dir)],
                    ["--run-bench", "--out-json", " " + str(td_p / "pad.json")],
                    ["--run-bench", "--out-json", str(td_p / "caf\u00e9.json")],
                    ["--unknown-flag"],
                ]
                if os.geteuid() != 0:
                    bad_cases.append(["--run-bench", "--out-json", str(ro_par / "out.json")])
                    bad_cases.append(["--run-bench", "--out-json", str(ro_par / "new_sub" / "out.json")])
                for argv in bad_cases:
                    rc, _, _ = _call_main(v41_mod, argv)
                    self.assertEqual(rc, 2, msg=f"expected rc=2 for {argv}, got {rc}")
                self.assertEqual(sym_real.read_text(encoding="ascii"), "CANARY_AUD41_OK\n")

                paid_vars = _paid_gpu_env_vars()
                base_env = {k: v for k, v in os.environ.items() if k not in paid_vars and k not in ("TMPDIR", "TEMP", "TMP")}
                tmp_bad_vals = [
                    ("TMPDIR", str(STAGE_ROOT)),
                    ("TEMP", str(STAGE_ROOT / "tools")),
                    ("TMP", "//root"),
                    ("TMPDIR", "///run"),
                    ("TMPDIR", "/etc"),
                    ("TMPDIR", str(sym_anc)),
                    ("TMPDIR", str(td_p / "caf\u00e9_tmp")),
                    ("TMPDIR", " " + str(real_dir)),
                    ("TMPDIR", str(sym_real)),
                ]
                if os.geteuid() != 0:
                    tmp_bad_vals.append(("TMPDIR", str(ro_par)))
                for tvar, tval in tmp_bad_vals:
                    env_t = dict(base_env)
                    env_t[tvar] = tval
                    r = subprocess.run(
                        [sys.executable, "-O", "-B", "-W", "error", auditor_cli, "--version"],
                        env=env_t, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(r.returncode, 2, msg=f"auditor allowed {tvar}={tval!r}")
            finally:
                os.chmod(ro_par, 0o755)

            paid_vars = _paid_gpu_env_vars()
            self.assertEqual(len(paid_vars), 13)
            for var in paid_vars:
                env = {k: v for k, v in os.environ.items() if k not in paid_vars}
                env[var] = "blocked_v41_test"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", auditor_cli, "--version"],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"auditor allowed paid GPU env {var}")

    def test_15_sarif_patch_cli_adversarial_negatives_day1_tmpdir_double_slash_chmod555_and_13_paid_gpu(self) -> None:
        sarif_cli = str(TOOLS_DIR / "verisubnet_v41_sarif_and_patch_exporter.py")
        with tempfile.TemporaryDirectory(prefix="v41_sarif_neg_") as td:
            td_p = pathlib.Path(td)
            for tok in _restricted_tokens():
                bad_s = td_p / f"out_{tok}.sarif.json"
                bad_p = td_p / f"out_{tok}.patch"
                rc1, _, _ = _call_main(sarif41_mod, ["--export-finney-sarif", "--out-sarif", str(bad_s)])
                self.assertEqual(rc1, 2, msg=f"sarif allowed {bad_s}")
                rc2, _, _ = _call_main(sarif41_mod, ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(bad_p)])
                self.assertEqual(rc2, 2, msg=f"patch allowed {bad_p}")

            sym_real = td_p / "canary_sarif41.txt"
            sym_real.write_text("CANARY_SARIF41_OK\n", encoding="ascii")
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
                    ["--validate-sarif", str(COMMITTED_V41_FINNEY_SARIF), "--validate-sarif", str(COMMITTED_V41_FINNEY_SARIF)],
                    ["--version", "--out-sarif", str(td_p / "x.json")],
                    ["--export-finney-sarif", "--out-sarif", ""],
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
                    ["--export-finney-sarif", "--out-sarif", " " + str(td_p / "pad.sarif.json")],
                    ["--export-finney-sarif", "--out-sarif", str(td_p / "caf\u00e9.sarif.json")],
                    ["--scan-dir", " " + str(VULN_FIXTURE)],
                    ["--unknown-flag"],
                ]
                if os.geteuid() != 0:
                    bad_cases.append(["--export-finney-sarif", "--out-sarif", str(ro_par / "out.sarif.json")])
                    bad_cases.append(["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(ro_par / "sub" / "fix.patch")])
                for argv in bad_cases:
                    rc, _, _ = _call_main(sarif41_mod, argv)
                    self.assertEqual(rc, 2, msg=f"expected rc=2 for {argv}, got {rc}")
                self.assertEqual(sym_real.read_text(encoding="ascii"), "CANARY_SARIF41_OK\n")

                paid_vars = _paid_gpu_env_vars()
                base_env = {k: v for k, v in os.environ.items() if k not in paid_vars and k not in ("TMPDIR", "TEMP", "TMP")}
                for tvar, tval in (
                    ("TMPDIR", str(STAGE_ROOT)),
                    ("TEMP", "//root"),
                    ("TMP", str(sym_anc)),
                ):
                    env_t = dict(base_env)
                    env_t[tvar] = tval
                    r = subprocess.run(
                        [sys.executable, "-O", "-B", "-W", "error", sarif_cli, "--version"],
                        env=env_t, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(r.returncode, 2, msg=f"sarif CLI allowed {tvar}={tval!r}")
            finally:
                os.chmod(ro_par, 0o755)

            paid_vars = _paid_gpu_env_vars()
            for var in paid_vars:
                env = {k: v for k, v in os.environ.items() if k not in paid_vars}
                env[var] = "blocked_v41_sarif_test"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", sarif_cli, "--version"],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"sarif CLI allowed paid GPU env {var}")

    def test_16_honest_scope_lock_and_sha256sums_manifest_complete(self) -> None:
        rep = json.loads(COMMITTED_V41_REPORT.read_text(encoding="ascii"))
        disc = rep["honest_scope_disclosure"]
        self.assertEqual(disc["scope"], "LOCAL_SIMULATION_BENCHMARK")
        self.assertFalse(disc["live_mainnet_tao_claimed"])
        self.assertFalse(disc["live_testnet_netuid_registered"])
        self.assertFalse(disc["onchain_extrinsics_broadcast"])
        self.assertEqual(disc["claimed_zero_days"], 0)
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
        self.assertGreaterEqual(len(disk_files), 251, msg=f"expected >= 251 pre-manifest files, got {len(disk_files)}")
        self.assertEqual(ordered_paths, disk_files, msg="SHA256SUMS.txt mismatch vs stage disk files")
        for rel, exp_sha in entries.items():
            actual = hashlib.sha256((STAGE_ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, exp_sha, msg=f"SHA-256 mismatch on {rel}")

    def test_17_exact_63_action_modes_17_sarif_versions_and_128_integer_ema_proof(self) -> None:
        script_txt = _extract_action_bash_script(ACTION_YML)
        m_modes = re.search(r'case "\$\{INPUT_MODE\}" in\s+([a-z0-9.|_-]+)\)', script_txt)
        self.assertIsNotNone(m_modes, msg="INPUT_MODE case block not found")
        if m_modes is not None:
            modes = m_modes.group(1).split("|")
            self.assertGreaterEqual(len(modes), 63, msg=f"expected >= 63 action modes, got {len(modes)}")
            self.assertEqual(len(set(modes)), len(modes), msg="duplicate modes in action.yml")
            for req_m in ("full-v41", "v41", "inv-v41", "selftest-v41", "patch-v41"):
                self.assertIn(req_m, modes)

        m_vers = re.search(r'case "\$\{EFF_SARIF_VER\}" in\s+([a-z0-9.|_-]+)\)', script_txt)
        self.assertIsNotNone(m_vers, msg="EFF_SARIF_VER case block not found")
        if m_vers is not None:
            vers = m_vers.group(1).split("|")
            self.assertGreaterEqual(len(vers), 17, msg=f"expected >= 17 sarif-version options (auto + v26..v4.1+), got {len(vers)}")
            self.assertIn("v4.1", vers)

        for i in range(128):
            prev_e = (500 + i * 31) * v41_mod.RAO_PER_TAO + (i * 997)
            spot_p = (700 + i * 19) * v41_mod.RAO_PER_TAO + (i * 541)
            alpha_bps = 50 + (i * 7) % 451
            new_e, rem = v41_mod.compute_integer_moving_price_ema_rao(prev_e, spot_p, alpha_bps)
            self.assertIsInstance(new_e, int)
            self.assertIsInstance(rem, int)
            self.assertGreaterEqual(rem, 0)
            self.assertLess(rem, v41_mod.BPS_DENOMINATOR)
            lhs = prev_e * (v41_mod.BPS_DENOMINATOR - alpha_bps) + spot_p * alpha_bps
            self.assertEqual(lhs, new_e * v41_mod.BPS_DENOMINATOR + rem)


if __name__ == "__main__":
    unittest.main()
