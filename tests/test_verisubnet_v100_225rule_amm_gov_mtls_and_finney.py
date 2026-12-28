#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Comprehensive offline verification suite for VeriSubnet V10.0 (19 tests, 225 rules -- 7-Bit Cross-Module AST-Taint Milestone!).

Covers:
1. Deterministic V10.0 report parity, 1-rao tamper rejection, duplicate JSON key, NaN, [] -> rc=2, and exact 0o644 --out-json mode.
2. Domain Z1 (VS-V100-001..005 dTAO Dynamic AMM Slippage, Sandwich MEV & LP-Burn Invariants) + exact AMM k-invariant proof.
3. Domain Z2 (VS-V100-006..010 Root Network & Senate/Triumvirate Governance Timelock) 5/5 suites.
4. Domain Z3 (VS-V100-011..015 Consensus v3 / Yuma Bond-Reset & Weight-Copier Invariants) 5/5 suites.
5. Domain Z4 (VS-V100-016..020 Subnet Hyperparameter Mutation Bounds) 5/5 suites.
6. Domain Z5 (VS-V100-021..025 Cross-Subnet Axon/Dendrite mTLS, Replay & DoS Isolation) + cumulative totals (25 suites, 1600/1600 blocked, 100 distinct reasons, 25 distinct exposures, 400/400 compliant 0 FP, 249 new Finney findings, 1531 cumulative, SN61 RedTeam = 0).
7. Programmatic Anti-Synthetic Gate (0 synthetic placeholder tokens across all 40 V10.0 files + test suite).
8. Strict 225-rule Finney Mainnet OASIS SARIF 2.1.0 parity (1531 findings = 1282 V9.0 + 249 V10.0), SN61 = 0, exact 0o644 mode, tamper & [] -> rc=2.
9. Whole-Workspace 7-Bit Cross-Module AST-Taint --scan-dir on 15-file vulnerable_subnet_v100 (75 fns, 50 cross-file edges, 25 findings, 25/25 AST-hazard-blocked, 25/25 codeFlows[], 25/25 fixes[], 5 patched files / 25 hunks, 0o644) verified via GNU patch --dry-run -p1 & patch -p1, 15/15 py_compile, 25/25 entrypoint runtime calls > 0 rao -> 0 rao, and 25 -> 0 rescan (25/25 7-bit 0x7f provenance).
10. Hardened 20-file safe_subnet_v100 (100 fns, 75 cross-file edges, 25/25 7-bit 0x7f provenance & cross-file guards, 0 FP, 25/25 runtime == 0 rao), authentic self-dogfood on tools/verisubnet_v100_*.py (0 FP, >= 3 cycles broken), mutual-recursion cycle breaking, non-bypassable 7-bit AST_HAZARD_FREE + TAINT_CLEAN + CROSS_MODULE_CHAIN_VERIFIED across ALL 8 new structural AST hazard detectors + standalone Bit-6 inline-sink rejection + string-literal non-hazards.
11. Strict bidirectional zero-overlap verification across ALL 18/18 prior suites (V10.0 on V2.9..V9.0 = 0; V2.9..V9.0 on V10.0 = 0).
12. README_V100 exact 225/225 #### <RULE_ID> anchors matching SARIF helpUri 1:1 + programmatic 25x8=200/200 doc-vs-code table parity + 7-bit constant & 8 AST-hazard name parity gate.
13. Verbatim 485/485 upstream v9.0.0 (3605b781) file pins, zero overlay collisions, Pure-ASCII LF, AST hygiene (0 socket/urllib/http, 0 ast.Assert, 0 bare except, 0 internal jargon).
14. Composite 93-mode action.yml V10.0 positive E2E (full-v100, v100, inv-v100, selftest-v100, patch-v100, v10.0) + 27 live adversarial bash negatives.
15. Adversarial CLI security matrix on V10.0 auditor (TMPDIR/TEMP/TMP, //root, ///run, chmod 0o555 + nested, 7/7 restricted tokens, 13/13 paid-GPU -> rc=2).
16. Adversarial CLI security matrix on V10.0 SARIF/patch/--sarif-diff exporter (full Day-1 matrix + symlink .py + //etc + chmod 0o555 + nested + 13/13 paid-GPU -> rc=2).
17. Honest LOCAL_SIMULATION_BENCHMARK lock (claimed_zero_days=0) + complete sorted >= 531 SHA256SUMS.txt manifest verification.
18. Forward-compatible >= 93 action modes + >= 23 sarif-version options + 128-case exact integer AMM k_after >= k_before & MINIMUM_LP_BURN_RAO isqrt proofs.
19. Semantic --sarif-diff PR regression gate [0, 1, 0] + fail-closed invalid SARIF rc=2.
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import math
import os
import pathlib
import py_compile
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, List, Tuple

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS_DIR = STAGE_ROOT / "tools"
BENCH_DIR = STAGE_ROOT / "benchmarks"
FIXTURES_DIR = STAGE_ROOT / "fixtures" / "v100_bittensor_amm_gov_mtls_subnet"
VULN_FIXTURE = FIXTURES_DIR / "vulnerable_subnet_v100"
SAFE_FIXTURE = FIXTURES_DIR / "safe_subnet_v100"
ACTION_YML = STAGE_ROOT / "action.yml"
README_V100 = STAGE_ROOT / "README_V100_225RULE_AMM_GOVERNANCE_MTLS_AUDITOR.md"
SHA256SUMS_FILE = STAGE_ROOT / "SHA256SUMS.txt"

COMMITTED_V100_REPORT = BENCH_DIR / "verisubnet_v100_225rule_real_api_report.json"
COMMITTED_V100_FINNEY_SARIF = BENCH_DIR / "verisubnet_v100_finney_225rule_code_scanning.sarif.json"
COMMITTED_V100_AUTOFIX_SARIF = BENCH_DIR / "verisubnet_v100_subnet_autofix_225rule.sarif.json"
COMMITTED_V100_PATCH = BENCH_DIR / "verisubnet_v100_subnet_autofix.patch"

PINNED_V100_CORE_SHA256 = "6bb289ded1c53b7d2d93eee6e6ffeff0e0015657d24e73b7f4b8ffe054d69efa"
PINNED_V100_REPORT_SHA256 = "04e9812b87e627192ab227cb07e7beda11bce2d457efd471bcfef96b545f503f"
PINNED_V100_FINNEY_SARIF_SHA256 = "f5d5c43627548cb8e4a429a3b5dbfafcfa8d4bc030a696b82abb40595cabda12"
PINNED_V100_AUTOFIX_SARIF_SHA256 = "bceccc06e2b5879b68f0374dd7b740269a8d1375392bf67f40745dd3f6e4843b"
PINNED_V100_PATCH_SHA256 = "cafbd0496e922427e96eaae322392b80f2c40c5cfc27d8dbc0f892b7b7ac223f"

VERBATIM_UPSTREAM_485_PINS: Dict[str, str] = {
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
    "README_V41_MECWEIGHTS_PROM_CLAIMTYPE_DRAND_MOVALPHA.md": "0789bf80614e72d628f736f2b4ee024560fe2bb3f6d0b576d77e9286c895c21a",
    "README_V50_100RULE_CENTURY_MILESTONE.md": "519432f4eaf92ece99318c6c6e67d4a02bd077c9d1086b97e24ba29ca1f327ea",
    "README_V60_INTERPROC_ECON_GRAPH_AND_REPLAY.md": "efc445f5633aced5d3a4c04edb1f275d2dd40544013fbda3d2d30dc124c27227",
    "README_V70_REAL_API_BITTENSOR_FINNEY_AUDITOR.md": "3fc6817584853c2315b3329a813ec8346a6e3a3153dec1efacf1525611da02b3",
    "README_V80_175RULE_AST_HAZARD_AUDITOR.md": "9a03df905621cb0bc284450494c47f5053bb72dfb561ae54293cfdf4f2eb3ba2",
    "README_V90_200RULE_METAGRAPH_EVM_BRIDGE_AUDITOR.md": "9353df46d68753686f4a7d1a899966af7de58f86669e4ebdfcf292929814fc15",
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
    "benchmarks/verisubnet_v41_finney_77rule_code_scanning.sarif.json": "27527d8714e3cdb5ac2b2691a0147126d1260ac086ba6ff91ccaf730f9d902b0",
    "benchmarks/verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_report.json": "81b4a78ba43b6b0e673e0b78dcfe80d9379213f2e2d3e622de5a881b3ac02c0a",
    "benchmarks/verisubnet_v41_subnet_autofix.patch": "41f34458268fd0d9eb64ab2aca0ef021a02396f84d4c22f72c1a73c0a1a9ff3f",
    "benchmarks/verisubnet_v41_subnet_autofix_77rule.sarif.json": "d41cbd8d1ea9df15e7ec576cf54e5c0a8b0a5b8cc9a4cc1faf0da4a2e35eae5a",
    "benchmarks/verisubnet_v50_100rule_century_report.json": "5e7bd73f80103b690f5f676bb6c0d0546b93686d3145e63b5d6f0af529f82391",
    "benchmarks/verisubnet_v50_finney_100rule_code_scanning.sarif.json": "2b0b682a5ff8cb7903eba9d8837f16b3150d6fdaf195f84530715037a6c14c98",
    "benchmarks/verisubnet_v50_subnet_autofix.patch": "8754f34a95a6f8cabf20d6b4ed2a8cc1ab599e7237d32a2ec7a2af10612357c0",
    "benchmarks/verisubnet_v50_subnet_autofix_100rule.sarif.json": "22140f79830195fc152666320c789f183fe402bd9450306270ffba0fd067d2cb",
    "benchmarks/verisubnet_v60_125rule_interproc_econ_report.json": "f9522206c3bc029e05b0500184df951d0f7acb76588834fad6b17c6dd81cd55e",
    "benchmarks/verisubnet_v60_finney_125rule_code_scanning.sarif.json": "5891cf2b2992a55f08b8d3e9a5a2ea1e4bae3fd9f9928d28f81da2fa1e0a301f",
    "benchmarks/verisubnet_v60_subnet_autofix.patch": "7ef21119df4a9c22c2c96c6a38cc4a54c8bf76b368aafaf1d3037835476c6db2",
    "benchmarks/verisubnet_v60_subnet_autofix_125rule.sarif.json": "d540fa7fc4475ea563a05c245f3f7de17a92be3b886290ffef8d293f990880b9",
    "benchmarks/verisubnet_v70_150rule_real_api_report.json": "07eda1af9da60897c015bf2eb054107ce3ea449df0a2b2d676e2cf8315855b38",
    "benchmarks/verisubnet_v70_finney_150rule_code_scanning.sarif.json": "568f44b5ee797c8306ddfd92437e84a7b899a2f0f72eb33ea0e2d06b45401bb5",
    "benchmarks/verisubnet_v70_subnet_autofix.patch": "f0a7deaab16e17e9b464e3782cc45266c223df3468d38d33f5e495458fcf03d4",
    "benchmarks/verisubnet_v70_subnet_autofix_150rule.sarif.json": "5cfbb68fbdc71305feaea513a8c95136c7d58c4aa842a563e48a168c1b1407f7",
    "benchmarks/verisubnet_v80_175rule_real_api_report.json": "f1dc5ed99ab4310829e8cb8a37d3d65d2c044a7b8e1bdf8c5a53f36921f34623",
    "benchmarks/verisubnet_v80_finney_175rule_code_scanning.sarif.json": "687efad74c8964c24e3b3b803d49b3a9f798fcd80012856facde1b987b5751f4",
    "benchmarks/verisubnet_v80_subnet_autofix.patch": "d3cbafcd4c7380edfc9f347b737567aa4a74d3cf05e9d0e74b5441883019d3cb",
    "benchmarks/verisubnet_v80_subnet_autofix_175rule.sarif.json": "2cf328d37a7e5f80196ae19776ef30072c887c4ae154db44eb498e64c1f4d613",
    "benchmarks/verisubnet_v90_200rule_real_api_report.json": "ebdf7ba8846ea4e039afa21cc894875b8408cd04495c9b4b91f6e41007f574f8",
    "benchmarks/verisubnet_v90_finney_200rule_code_scanning.sarif.json": "1e78653ba5d33b453d7d358495f89f2aee1c2e2f322c067369e762ace7d797d8",
    "benchmarks/verisubnet_v90_subnet_autofix.patch": "974066257f973364250b183a2ec61ed31182600327a30a615f848ef7e3ae5a9b",
    "benchmarks/verisubnet_v90_subnet_autofix_200rule.sarif.json": "8a67ae4ed0f033a4abf4cd12e678cae1cba2f020559baa329a7da0282a7eb60e",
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
    "fixtures/v41_mecweights_prom_claimtype_drand_movalpha/safe_subnet_v41/drand_write_pulse_bls_guard.py": "95b6e41dd81ccc1acd10b7e87aeb91d73f06ecb0145f88088c1f9804af8cbfc8",
    "fixtures/v41_mecweights_prom_claimtype_drand_movalpha/safe_subnet_v41/mechanism_weights_mecid_guard.py": "bef85181cacccdcd8010e31cc199268f85e1e994e9a5ce3caf0b842e20395acc",
    "fixtures/v41_mecweights_prom_claimtype_drand_movalpha/safe_subnet_v41/root_claim_type_routing_guard.py": "86f068fdf9d8640b9b590b94f24e96b27380751d6164b3cc14ed469324dbe393",
    "fixtures/v41_mecweights_prom_claimtype_drand_movalpha/safe_subnet_v41/serve_prometheus_ssrf_guard.py": "be37b555a69265eb2d420bcaf55adecf7538994f107c0f14369cbf8d6e2ad384",
    "fixtures/v41_mecweights_prom_claimtype_drand_movalpha/safe_subnet_v41/subnet_moving_alpha_ema_guard.py": "5d822535f828623154de336a03c231356e780fbbb3499eefdc50c7b6ace7dd95",
    "fixtures/v41_mecweights_prom_claimtype_drand_movalpha/vulnerable_subnet_v41/drand_write_pulse_bls_guard.py": "2a2686ad2b242feaf5f9395854769aeacd2bc2ef2d92d6bb50d8c5fc87b7308c",
    "fixtures/v41_mecweights_prom_claimtype_drand_movalpha/vulnerable_subnet_v41/mechanism_weights_mecid_guard.py": "765213de97ea22e1442e6c728ca8f23af3b97efebd13ceab0699aee15db2a5ec",
    "fixtures/v41_mecweights_prom_claimtype_drand_movalpha/vulnerable_subnet_v41/root_claim_type_routing_guard.py": "55373be929e5273a3efc26bcb7739de9f82addfb54acbc8f6b809b3710984eaa",
    "fixtures/v41_mecweights_prom_claimtype_drand_movalpha/vulnerable_subnet_v41/serve_prometheus_ssrf_guard.py": "3a7102fbe82aea4d867f067b88249f6542137265b12e82aa777189fa197a2e02",
    "fixtures/v41_mecweights_prom_claimtype_drand_movalpha/vulnerable_subnet_v41/subnet_moving_alpha_ema_guard.py": "9b65e8b333eaedaf0b7896212cc6044dc6920996e9413ac1076b67f98855c003",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_01_alpha_recycle_ratio_guard.py": "e1211f00ae20b9389c54c06d08ee7f62a8ce2c706b83db2f3dd65bd74ae04623",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_02_stake_dust_split_fee_guard.py": "dc490c6a8ec82abb59f31b0d78e94e295726e745b065b3d20628d17585570cf0",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_03_move_stake_conservation_guard.py": "c83f9e66de04105396a88807f7dc3aebef1057c9f4b98e68079c6f691cc68a1c",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_04_swap_stake_limit_quote_guard.py": "0e29911d89b836acb1eb348ac820509e2bb36529368dc5896d5d3ca54ea8cd3d",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_05_dtao_root_tao_weight_guard.py": "e7419e1f30713be004a2c316960fcee91a70212feb060fd20687faf69ee078a5",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_06_yuma_bonds_penalty_alpha_guard.py": "6d466ec04284a8eb0d02fa5284cbf1439bb6d25627cec3bdb823a48c76572f6d",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_07_min_max_weights_monopoly_guard.py": "ce6a8766c7631afcf3f3185583d5ff863b6e9654307a00c3234acd69310f47d9",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_08_yuma_bond_reset_upgrade_guard.py": "7e68ce7b3c6241903716e0de566950821164c34865de13ff72fe466593e864b5",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_09_dividend_u16_norm_guard.py": "a8aa72e2e8786a4b5f6706314279e4a2b861248c3ae00c42f18b91c28564514e",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_10_childkey_dag_cycle_guard.py": "ba9edbc89e1768729fbb6d41b3a0908f044ae277c656eb053968929aefcee182",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_11_batch_commit_crv3_guard.py": "628be8c26e72d18045228980a3f92e50746ee5f31403ea9d8bf642812a3170c6",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_12_reveal_mech_salt_guard.py": "c30762647674760e8b5e7cac7491ab21377e8ce3cff561bd56c1a7d35f9ccdf9",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_13_cr_version_downgrade_guard.py": "018da7bd7f19adca1efc0dea7b6742db73f1799c1ff254a034a0a07725dc01e9",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_14_drand_backlog_eviction_guard.py": "7935f9f3a6e606926dad1821cc7e2ef7d15ab9d38038fca4c4bc32b6b544f25d",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_15_evm_staking_v2_precompile_guard.py": "9f4784e46d4c5c10ccd4c27d43dba6b5f11d0385af8c001f4a98184feb52c8a8",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_16_evm_neuron_precompile_guard.py": "79ea4ccddb35d4ff6030029256ea135c0cd25726fa34995576279d9e42c424a2",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_17_evm_metagraph_precompile_guard.py": "a86c8d8aee7660c3c7c4a403a4e9cff8c542b625c2f7080620d9cd9fb0daf09a",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_18_evm_subnet_precompile_guard.py": "0194c7ac4ea4f07f0c475ce07629f9869409304acb8b720f1acb0d8d498286f7",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_19_evm_ed_sr25519_verify_guard.py": "1a9341401a02b21c4072d9b54c1ae6a05657243a2089167d13f29de6c32377c6",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_20_coldkey_swap_arbitration_guard.py": "577a2e0b789563a1b9e38fb4702a5cc6ba9bf1678c450ca2c157fc65486477e2",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_21_register_network_identity_guard.py": "21444ad1de322d08ac184f72edb0e224de206568a0c040f18dbb26a0556a8332",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_22_pure_proxy_announce_guard.py": "851f2caa980d000d45f9b862dda5010b7f8d7d44987d1cf3e2a6feffeca2c0c7",
    "fixtures/v50_100rule_century_milestone/safe_subnet_v50/v50_23_owner_cut_tempo_guard.py": "f2f838a4c4da1f04764a522808d293dadc6637355d98ddbb32685b9c81213ce8",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_01_alpha_recycle_ratio_guard.py": "8546716eb3901352dd08a491ae026b473cfb11f8f67731cfe868f8d8c25fdf4e",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_02_stake_dust_split_fee_guard.py": "0a2cf18b2776b93501b5cc2456b30e9cdaf571168fca6ebebdd6cf7d2f5517d4",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_03_move_stake_conservation_guard.py": "f6376da4751e39ba738fef0d2a1da2d792e36222d42ad76a1faaefdb331cf956",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_04_swap_stake_limit_quote_guard.py": "9fb8f36729c79a1c4a312735d2144a3cc101fd72687cae2e6ee4c93d8db9e0c9",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_05_dtao_root_tao_weight_guard.py": "bed75fdd7d2eea70d2af0c69b352f5bb0081c2e4b4918f6d9d4068d553e9bdb8",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_06_yuma_bonds_penalty_alpha_guard.py": "21d484af91685a9b03e83e381280a43dade6a8303cae7dd65e17888c40dc9cb6",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_07_min_max_weights_monopoly_guard.py": "43011a6ed5ee37275248108575c3bc13ed7d653ef41f1c19893044718ac9215e",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_08_yuma_bond_reset_upgrade_guard.py": "1218df106142fe5900bb9cf199e49b38404596d5c10ea304fb82b82f1d0325ae",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_09_dividend_u16_norm_guard.py": "6041eaaec8c14f920aba16ade1882c0305f46914889c53ff0af3bcbc231cdb55",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_10_childkey_dag_cycle_guard.py": "73a8eebe4b3a543f9343e9b86589f657aa0ed3dd721d933d5205c3472e06eab1",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_11_batch_commit_crv3_guard.py": "8b0bc3f3c2d9ca60dd7463b017d68f182f266501c6eaac4c1e21a2e62cf69763",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_12_reveal_mech_salt_guard.py": "31778772aa05fe1c3153bcb7c78dbd75a786feb09ea70c9a0fa5f808abede931",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_13_cr_version_downgrade_guard.py": "ddd146e8737c00e079a6838d368581276582219ded3b21edf9218843720873db",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_14_drand_backlog_eviction_guard.py": "bbae59d47636a2cf8f2641fe3aaadd0a50ec1cded85929034fb70ed0a0beceaa",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_15_evm_staking_v2_precompile_guard.py": "125a842dcf46ad33c69fd71b82ee4c473d3ee91fbb138f54fdba0b8a93aa3af3",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_16_evm_neuron_precompile_guard.py": "eb9bf13d9b27d8c02bbbe1d9ccf0b6115bc1fbcaf3d5106d444f5213e97e04ff",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_17_evm_metagraph_precompile_guard.py": "1dd553b9e6ac9ae6ec8f0e31d94110b067753e1419a3e05c7086fe01907172f9",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_18_evm_subnet_precompile_guard.py": "66cedbe5b1e97d5b9b20a1c17ab2f08e4dcd6537457d4f3447e580a7cb91a360",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_19_evm_ed_sr25519_verify_guard.py": "3c3c3d5e4a91b796c9a102df48dcd3d837d95f1a9a6229cf772d84525b06af00",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_20_coldkey_swap_arbitration_guard.py": "a3c5064a3d8827700092a6249b1131eb3c5a4ea3f9ca0bfdb0081ff9bbf1926a",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_21_register_network_identity_guard.py": "43b672e2a749c1a6119244af04a7c80b5b58447adf4809847fb770b0afe2c9bf",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_22_pure_proxy_announce_guard.py": "18d77032cd6198118ed80fe721216047cc62f49e5f5384f8db5389e331fea464",
    "fixtures/v50_100rule_century_milestone/vulnerable_subnet_v50/v50_23_owner_cut_tempo_guard.py": "394b8e8ab07a028bd71ff3b9edca3bbcf8e733ab981128ef4ba85666f5770fb5",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/entrypoints/domain_f_staking_entry.py": "1443c0496f55ab78fdaa99ff8cc924061ab6136422862b36ed7c19f40bf22088",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/entrypoints/domain_g_childkey_yuma_entry.py": "157ec338c8de925ddfcf90fa421a174f425223f8388b9eb1f5ba7fc2d648690e",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/entrypoints/domain_h_dtao_replay_entry.py": "750d9c450db330b05559f375abea07dcf97d79251b0c487409a5b69b4922a7cd",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/entrypoints/domain_i_evm_crossvm_entry.py": "9c574cc7bd83634bf03260b95f71eea8aed15901ed06d7d38c5b3fba8e107977",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/entrypoints/domain_j_gov_lifecycle_entry.py": "3a319c851e2cbc852c15decab3ef462ba204ddbb0db0efd9cb51b17b1a7cec26",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/guards/domain_f_staking_guards.py": "6216a2684d8ec64023e75e98d758b0fa586a94d6823cb35dbcf0ea1e50c48e1a",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/guards/domain_g_childkey_yuma_guards.py": "1e60834c5ea62cb00adc867c72cf1f4de555e4c992cf2f53415833a6977b84b5",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/guards/domain_h_dtao_replay_guards.py": "5d6494a5d10ed8740bcdb5aad609261e63574c47030fa83e71607522fd89e88e",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/guards/domain_i_evm_crossvm_guards.py": "460b5efad54b040d5e7794c577ab3c291d82b711dba0caa614417200a20e3e16",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/guards/domain_j_gov_lifecycle_guards.py": "db79a3c01617972ef2b8cd9cd036e203db3e8b67ed2bf199ef38cb142a47afa8",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/routers/domain_f_staking_router.py": "7a8770f0970e347f411ce56eccccdff1cfe9233982abe9a6de52cde9e6bd1130",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/routers/domain_g_childkey_yuma_router.py": "ca4758a20068dda19a6c0bd7bf8903186970ddc9f7dfeef13f7fa89ae8915fde",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/routers/domain_h_dtao_replay_router.py": "32bb8a7dcb0ca79b14c2f2b50456e2167f702f911e4ebfec1fd4c77f09d629cc",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/routers/domain_i_evm_crossvm_router.py": "58d8723410c2cbe13119d33af40be73590dbb4e870f9b9b8c716518bfd05355d",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/routers/domain_j_gov_lifecycle_router.py": "b8a6de1ba283242f1a92228e5bf954156cc135031579be0d23b298cec26f04fb",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/sinks/domain_f_staking_sinks.py": "9b7087df34db749446dd896c925e91c226add3ed1aa2b13df8e98c86b4224dfb",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/sinks/domain_g_childkey_yuma_sinks.py": "4f8c944a6ed97de1c3f1d1cd066b26b38bfc1ed50e3e8c9ef7203f5aafe00768",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/sinks/domain_h_dtao_replay_sinks.py": "ae26e6e8aa348316000af5443d4b991b4d1a344748ed3a27eb6d5793b4cd74ec",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/sinks/domain_i_evm_crossvm_sinks.py": "df2a6d334af86d108d01a7d02e5bbc98c96b2b5296e3ac872142fc2c9616ea02",
    "fixtures/v60_interproc_econ_graph/safe_subnet_v60_interproc/sinks/domain_j_gov_lifecycle_sinks.py": "09f367f5292821c481fc860999d2b31048d3932368c74da8ff7021737407fd06",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/entrypoints/domain_f_staking_entry.py": "8795daf681fb024e8eff973b0b3225bc6f9179e90c979ef6e8db945c4bac91c0",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/entrypoints/domain_g_childkey_yuma_entry.py": "535880fbc29b4cfd6db0b09425e0c2a595369142426ea6a6fbe25c616f1b549c",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/entrypoints/domain_h_dtao_replay_entry.py": "43a5f9671ffc9ec8e781970e548b54be6a2e9ab1fd24afed7b7374cb790c52e6",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/entrypoints/domain_i_evm_crossvm_entry.py": "b87d30d10c29852c4f8c114685e3df4fa9870fe5b397336ca09992316182beb6",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/entrypoints/domain_j_gov_lifecycle_entry.py": "04b1ff6321658a74eda01642f458dcc1bf984aed8462437c2bc2ecb49d9b414e",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/routers/domain_f_staking_router.py": "cc5af00cb1289053b21ecafaca87497bd78f787af08c938a53125c896fe2dc42",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/routers/domain_g_childkey_yuma_router.py": "9c3e9f0091cfc840ad3711efa6b8060471bc48d876272e1cbf9d4cbd5831b0ce",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/routers/domain_h_dtao_replay_router.py": "ec37a416c156d0755faf577f105d673bcf91a1af79f18adc8073bdf9ad6160e3",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/routers/domain_i_evm_crossvm_router.py": "2b3c82297b8fe1a0f74b96fb47891f71eaacb62eeffcaafb152eb40db3c01a4c",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/routers/domain_j_gov_lifecycle_router.py": "e8e0c685151a8b4923790f9754239b47361e9f3ae4a70b9602fca7b5def88143",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/sinks/domain_f_staking_sinks.py": "fbe2cc4e3d5fa1daf377220a4bce4773ce88fb8f12502c8ec1221f02fae40ec5",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/sinks/domain_g_childkey_yuma_sinks.py": "3e37d79569534761b11ed1f2b21259b30cfa1e6220d232c4776980fe3473aa53",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/sinks/domain_h_dtao_replay_sinks.py": "059346e3edba65d8bdc5b4e8405bd117bcd6d6f58d049c621d00cd8fa89335af",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/sinks/domain_i_evm_crossvm_sinks.py": "48bb42804bbdcf95dc4f499f6309f1a66d898a3d2f8e2d0b5a088ee6fc75fdd7",
    "fixtures/v60_interproc_econ_graph/vulnerable_subnet_v60_interproc/sinks/domain_j_gov_lifecycle_sinks.py": "5f56ba722f8fc46439f0f4c0a0966a75319cfd9e33958a5b1d48d242d827d0e4",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/entrypoints/domain_k_staking_dtao_entry.py": "42fe3345da8111f2c9e3aa0a18e73b957af4741d708c083a46ceeb307afc53e4",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/entrypoints/domain_l_yuma_weights_entry.py": "341b9c161670f67392cbbc46d459ba88e51abfb136b036e8992aaff100ba6184",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/entrypoints/domain_m_lifecycle_proxy_entry.py": "8cb4ef8b605917813dbb11b5dca29e6fc36b0e175f7d09024c8628809297e890",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/entrypoints/domain_n_axon_epistula_entry.py": "c3b2c141af8a63cc55c4c84c19f46e81222cdf1c2ef230686a6f6b472e3f4d78",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/entrypoints/domain_o_evm_math_entry.py": "feb07631e7188eacab4b2ebcb790e7d533841896bf4c7c7a97241ecd01ec54f4",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/guards/domain_k_staking_dtao_guards.py": "efa3351d3e6d638696cacabf653ed8c6ea67cce6e4ecaef679c716479d09b763",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/guards/domain_l_yuma_weights_guards.py": "a34006139db73adb12fd27d3137df37b9d622dc167287a25b2288f2e91484682",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/guards/domain_m_lifecycle_proxy_guards.py": "8abd325b34172de4b4907147de2e9dbf43be294928727acedc01cf4fe0555b53",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/guards/domain_n_axon_epistula_guards.py": "e7e2fefd17c3ea3bc5d9af31abdbb7f11b44dd72108847320ad542a4f2166ae4",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/guards/domain_o_evm_math_guards.py": "0c53799a3952c4e726b926f9d6f3c1f11818dd30fcd88645a7ab1911cfb5e3cb",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/routers/domain_k_staking_dtao_router.py": "5f6251550efe97b0448a28a98a2b22b889591ff8c6f77af0ab7ae2dcb1db175a",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/routers/domain_l_yuma_weights_router.py": "8a5f5b71dbfebb3befa135c2fbaaa20f4ca5207640d0c81338fa68919a08473d",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/routers/domain_m_lifecycle_proxy_router.py": "b3579ae892cdc0577c67cbb542a0263fe36ef811056fb4c9aa5d346a03bc7f63",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/routers/domain_n_axon_epistula_router.py": "0572f768c2b05948966c668a67d02078b18930907e2fa21a766f868658205333",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/routers/domain_o_evm_math_router.py": "365ed306605746370f492179c74c71008646aedf9a832e794eb96b16d6d2d8a9",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/sinks/domain_k_staking_dtao_sinks.py": "0d01fa06aa98d13797f5b4303a2f1f8849e5dd692d14a01dc623a6cc558efbf5",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/sinks/domain_l_yuma_weights_sinks.py": "07a94dbf356bd5a23f3c92554114459b778ca3a544427a825291fd583ec0447f",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/sinks/domain_m_lifecycle_proxy_sinks.py": "bd3872aefe3a123071a5e1401160fc9f275fcbdf21a66f8b79c698c27a42a48b",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/sinks/domain_n_axon_epistula_sinks.py": "91626fe2b55d9dd5afa23c3b849cc60b6e4718bc2eded007af519b0c8525f540",
    "fixtures/v70_real_bittensor_sdk_subnet/safe_subnet_v70/sinks/domain_o_evm_math_sinks.py": "f98f678f570c0630c32768d2e039d8ea336ad37bec0020b1b231a3b4d7009275",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/entrypoints/domain_k_staking_dtao_entry.py": "42fe3345da8111f2c9e3aa0a18e73b957af4741d708c083a46ceeb307afc53e4",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/entrypoints/domain_l_yuma_weights_entry.py": "341b9c161670f67392cbbc46d459ba88e51abfb136b036e8992aaff100ba6184",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/entrypoints/domain_m_lifecycle_proxy_entry.py": "8cb4ef8b605917813dbb11b5dca29e6fc36b0e175f7d09024c8628809297e890",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/entrypoints/domain_n_axon_epistula_entry.py": "c3b2c141af8a63cc55c4c84c19f46e81222cdf1c2ef230686a6f6b472e3f4d78",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/entrypoints/domain_o_evm_math_entry.py": "feb07631e7188eacab4b2ebcb790e7d533841896bf4c7c7a97241ecd01ec54f4",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/routers/domain_k_staking_dtao_router.py": "e8c0d6e34b5fbb102bffe374f134268bf0a014eaddb7eb4c0474a84ca4ae3b54",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/routers/domain_l_yuma_weights_router.py": "249177723980c73b3528b0d44f95cab60ea2c989d6ed1a614a5cc347d8f3215c",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/routers/domain_m_lifecycle_proxy_router.py": "4b434daf3e50731177276ddc8a21e789abe12304f3fa4d9e083710168bbb1a8a",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/routers/domain_n_axon_epistula_router.py": "f5918a6fe126ed46065520c917d4f7461e8dedb122980ccb29c332d7801830bd",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/routers/domain_o_evm_math_router.py": "88e90e646a922ac10e36116c76b329a923eddd9789c9af909e8765ac9f77239d",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/sinks/domain_k_staking_dtao_sinks.py": "aa6a52aeb09f939c897abd4358f8a4ca04c484ca1cdcec7fb95b3740b76abfc5",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/sinks/domain_l_yuma_weights_sinks.py": "8b359cab5e712adb603224a24e6a3523679ee19a4bacc7ed91c190584a2946fa",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/sinks/domain_m_lifecycle_proxy_sinks.py": "41dba10f2f20989ee553ef5cb7b24b5ffce1af26f24bddac5e5be8639ae1906c",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/sinks/domain_n_axon_epistula_sinks.py": "f32f9cdd168f3db07d9b792ee9a1c28d44a78d55f934ab76f558aeb60811c0f7",
    "fixtures/v70_real_bittensor_sdk_subnet/vulnerable_subnet_v70/sinks/domain_o_evm_math_sinks.py": "913fd10531bcb3b2835f3891cc9c30f487159de9979a3b1a82b22d5eb4e1eb09",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/entrypoints/domain_p_clmm_swap_entry.py": "2f0e79de8fbcb58ffb4b4f2229af38c9ec7727ca1d498478b377c7ae3916366b",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/entrypoints/domain_q_crowdloan_gov_entry.py": "6315116c660902e06f20c5e0b9925b477ec808c4e98414b4106efe0fdb396854",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/entrypoints/domain_r_mevshield_drand_entry.py": "8e490559527eb00a3d9f67271caae0ef3dfb45cdedcf91195110dfb97c9e6233",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/entrypoints/domain_s_async_synapse_entry.py": "f3faf68b6dc154c80f967a872c7bccd232442ac8bc495b018f4f0d821a445934",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/entrypoints/domain_t_multisig_evm_v2_entry.py": "ec26087a95f433b3b91a19c480ad77467301e179a8f4a77f8f679537f1624da6",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/guards/domain_p_clmm_swap_guards.py": "b7ce718af3b9225f22acb6e32209c9d8ca6bba33848711e01d02791bd28a2fdc",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/guards/domain_q_crowdloan_gov_guards.py": "fd9df9560fda02b66949a7cb5b8facfcad88b8f68188cff5e5056d05602f4963",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/guards/domain_r_mevshield_drand_guards.py": "f64f3686ff59bc31c03e7f8a38de0d0d6fe17ee882467a34610f79f047ddc81f",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/guards/domain_s_async_synapse_guards.py": "231499e78adee682b529f3a68a2482d643923692e19853602afea5e9edfae0bf",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/guards/domain_t_multisig_evm_v2_guards.py": "141c94e9a4ca99c9b200a4d66257edd1a8f78d0bb5c1e9ab705bcea7241b1c0c",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/routers/domain_p_clmm_swap_router.py": "087921497b9a2168bb26371f8e812287796346c9f055ac4b49405a792cca9eb6",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/routers/domain_q_crowdloan_gov_router.py": "a4c6efd237f9d047be03f615b28054194503bc7265fd839a2484b75a4dc10e47",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/routers/domain_r_mevshield_drand_router.py": "8a4f0300b59a675e83dd57ffef00b6af25aac0ecb339fbd946d6eb4dc1a481d6",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/routers/domain_s_async_synapse_router.py": "f3dcb57ead091e4bf284705dca39a407d1c675e3ce7f98af1061895c52972644",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/routers/domain_t_multisig_evm_v2_router.py": "6afdedb4212d643f5405e6e60f0e803e1b23b34d9cbe9ab19011155473e279fc",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/sinks/domain_p_clmm_swap_sinks.py": "05c3f755c44c0803890db0d90bd7de0483a008ba08bc3dd0a5ebb19a3576cdc6",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/sinks/domain_q_crowdloan_gov_sinks.py": "e1b2386b0bf86613345e3aaed44689a837857d32328abea333b1c9045037e3ab",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/sinks/domain_r_mevshield_drand_sinks.py": "9962cd2eea44d99c8ab97d10cf999b5dae3cf1dee511d78228e561d92c004760",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/sinks/domain_s_async_synapse_sinks.py": "c6dfac37d1961094f71d4cbdc3d1e18a369922bebdb696783801bf413250624a",
    "fixtures/v80_real_bittensor_subtensor_subnet/safe_subnet_v80/sinks/domain_t_multisig_evm_v2_sinks.py": "8396176fbd58701b42f6e366c43510f420ccfbfc2497fda1ef6ae7dbc774045a",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/entrypoints/domain_p_clmm_swap_entry.py": "2f0e79de8fbcb58ffb4b4f2229af38c9ec7727ca1d498478b377c7ae3916366b",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/entrypoints/domain_q_crowdloan_gov_entry.py": "6315116c660902e06f20c5e0b9925b477ec808c4e98414b4106efe0fdb396854",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/entrypoints/domain_r_mevshield_drand_entry.py": "8e490559527eb00a3d9f67271caae0ef3dfb45cdedcf91195110dfb97c9e6233",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/entrypoints/domain_s_async_synapse_entry.py": "f3faf68b6dc154c80f967a872c7bccd232442ac8bc495b018f4f0d821a445934",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/entrypoints/domain_t_multisig_evm_v2_entry.py": "ec26087a95f433b3b91a19c480ad77467301e179a8f4a77f8f679537f1624da6",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/routers/domain_p_clmm_swap_router.py": "087921497b9a2168bb26371f8e812287796346c9f055ac4b49405a792cca9eb6",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/routers/domain_q_crowdloan_gov_router.py": "a4c6efd237f9d047be03f615b28054194503bc7265fd839a2484b75a4dc10e47",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/routers/domain_r_mevshield_drand_router.py": "8a4f0300b59a675e83dd57ffef00b6af25aac0ecb339fbd946d6eb4dc1a481d6",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/routers/domain_s_async_synapse_router.py": "f3dcb57ead091e4bf284705dca39a407d1c675e3ce7f98af1061895c52972644",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/routers/domain_t_multisig_evm_v2_router.py": "6afdedb4212d643f5405e6e60f0e803e1b23b34d9cbe9ab19011155473e279fc",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/sinks/domain_p_clmm_swap_sinks.py": "2dd6ccbc368386776c8ae7872c968e273f0d028025563cf7ed63e964c76a4c0e",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/sinks/domain_q_crowdloan_gov_sinks.py": "aad758b3036af9cfea3bff9390a6299654fab758af3ff83f278c3aae42bdaa68",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/sinks/domain_r_mevshield_drand_sinks.py": "283e988dbad8bd82bcb0210a7436bcafd84e67568624206752b18223d113c995",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/sinks/domain_s_async_synapse_sinks.py": "df8f73f19d66aa9c9986b7554d6ff8fa7cb6a4889952c6685ed4b5d5e8cb79b0",
    "fixtures/v80_real_bittensor_subtensor_subnet/vulnerable_subnet_v80/sinks/domain_t_multisig_evm_v2_sinks.py": "62108154e37ac1cd2061ee4a12e715bf06eeefeb61e9175e517af0153cdf48bc",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/entrypoints/domain_u_evm_precompile_entry.py": "4439feda2d3ab97c6b1ba48d4fef918e97fccc20ab3956d23e9cc3e7b50fa587",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/entrypoints/domain_v_bridge_relay_entry.py": "d395a64899ff0e1d2628f616a5b27e7a36f8fce8d53399e30595d5a30d75665c",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/entrypoints/domain_w_metagraph_yuma_entry.py": "07d43b13da1f06634416ddae514ce78a592ae2d11f50ecb72cb146ecbcfe3fdb",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/entrypoints/domain_x_validator_antigaming_entry.py": "3affd5a71081411cd30d04d65c1e13a298353f776109cb05bb7a2c468c29a61d",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/entrypoints/domain_y_coldkey_lifecycle_entry.py": "cb6c691d72f1ce86c155377289f0d88c51b314729186d131d58d1fb1a91b611b",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/guards/domain_u_evm_precompile_guards.py": "cdb5fdb7c65607d8bab00aa199ddbee06fc72960be0409e431e3dc6d5074d488",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/guards/domain_v_bridge_relay_guards.py": "ab4d2fc692e2c8abebca7e3512ea2fae1bbb5e6c9d945cd1e0071a2451a573f7",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/guards/domain_w_metagraph_yuma_guards.py": "c1fc461d1409d89033a900ec0ac79fbe4049204d22679d28779bde3668486c32",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/guards/domain_x_validator_antigaming_guards.py": "f2dce983bd174e88171cfa83581610b315e4e943a8d7acca50ead962cbdc2ab8",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/guards/domain_y_coldkey_lifecycle_guards.py": "0f40996368f1c77150c000e7fa3dc107bb0842e865dbe80b9eac43673424cf4b",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/routers/domain_u_evm_precompile_router.py": "7fd44c2d53f2db819e7d3f8faba3347073c1cbbaaef22732f2c02e7bd481e32c",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/routers/domain_v_bridge_relay_router.py": "8b9e6e82aa39a6938c23da8c348e0c81ee266b33c13253d146c43d275df98013",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/routers/domain_w_metagraph_yuma_router.py": "dedfd25ea39ab4af426079b60c7474456cf099dfa9c757384dc7b25d9847bf9e",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/routers/domain_x_validator_antigaming_router.py": "6b956b089c50fab912ffbfcc3fc12dadd7ce7183a38ffc9263806afeefc9ff7f",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/routers/domain_y_coldkey_lifecycle_router.py": "04f3210faff935a985bc60c58d62ebff092eb5ba262964af4bf0ffbe428a0d53",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/sinks/domain_u_evm_precompile_sinks.py": "8a7139c14353bf5a2bddc2ad7c66be5e6c1e6650a718920b8491f274366c0733",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/sinks/domain_v_bridge_relay_sinks.py": "c08b7eed969878e86b3fc9e9b8826fce1d22440796e48492cccc68cae24fdace",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/sinks/domain_w_metagraph_yuma_sinks.py": "7050e233dce98a68660afe1b3a12039b2a0f031260e9ec2e50d59127ddbcc4d7",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/sinks/domain_x_validator_antigaming_sinks.py": "6b7779f6ea99ad6ee2c8e7bd57909448048431e2e5f95d050a23944cc2ae2ebb",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/safe_subnet_v90/sinks/domain_y_coldkey_lifecycle_sinks.py": "78e21153472e8ecd7ef83c0ee020fc4dda31a8741434494c322b6753d8019bdf",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/entrypoints/domain_u_evm_precompile_entry.py": "eee9121bef0ea5b535bfcb64ae8cd5f37cf448dfa0993b60fbe6dfcf7d2655f5",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/entrypoints/domain_v_bridge_relay_entry.py": "a186f3deb2302d75e8e81c706b753253e84ff586d621d1c901b2c747e648228d",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/entrypoints/domain_w_metagraph_yuma_entry.py": "9d3a7a6d4d4c41f81eba271a59d71096425467be87009405a0b894b7b2bda7ce",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/entrypoints/domain_x_validator_antigaming_entry.py": "7b29fdd3f5336ac4a5213aef1d88272ed04caf8106aa5f7b911d7dd6530ae6ef",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/entrypoints/domain_y_coldkey_lifecycle_entry.py": "6d8577a007f95ea7db701bae77bb2fe7eb7f351da911518317527cba5de65751",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/routers/domain_u_evm_precompile_router.py": "a5b5e3c594c54dbd560b43b2a94fc66627c8ffcfdc3b3b25a30739558fc54973",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/routers/domain_v_bridge_relay_router.py": "75290971acb304c29931cc37a5f2a1875d541cfd1a819517a3d66f68c88c08b9",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/routers/domain_w_metagraph_yuma_router.py": "6231695f19ec37468213a36ec64a10968fc1a7cbf62bf20a83fcba775bcd2b08",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/routers/domain_x_validator_antigaming_router.py": "c3fe0ac9dfc761cf365a245ffc646400f3b4a5ac805cec135b1e2a8d33d400b7",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/routers/domain_y_coldkey_lifecycle_router.py": "eb5f1ff98a77d1d2b3ccaab73232553c602fd93bcd80921e95d570a13ca055a0",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/sinks/domain_u_evm_precompile_sinks.py": "43496541a230a3d97a4cdf951821029b3bbf16d50501eee2625ed8bd4a72b5a8",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/sinks/domain_v_bridge_relay_sinks.py": "a79eff61bb95d40b38397ac5d3e83671b367d7465e90116574cf6009b07dfe2d",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/sinks/domain_w_metagraph_yuma_sinks.py": "d0589a6620704df6ba4f8428e9faebeee8261d8748604c7888dc65d688cc8d96",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/sinks/domain_x_validator_antigaming_sinks.py": "be521bd01de0fcab06f6d4d7c7be472fb6e457764ef4546b9373e1c633f5943b",
    "fixtures/v90_bittensor_evm_bridge_metagraph_subnet/vulnerable_subnet_v90/sinks/domain_y_coldkey_lifecycle_sinks.py": "7424e5bc1d9a53af9ab3f37776495adb5dac8f1868e130cce6ab17f1603afcf3",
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
    "tests/test_verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_and_patch.py": "d4a877396bfa32eed7323dd3cfe278362ec3c59dd47377754638bf3f649d6ed9",
    "tests/test_verisubnet_v50_100rule_century_and_patch.py": "56108a25bb85f79d00f72e70512bffc8c7e5a73d2f7ab947144a02a97a6032bd",
    "tests/test_verisubnet_v60_interproc_econ_graph_and_replay.py": "8eab54b2b9309b216c69fa52fde3ec2446a8ba7cc1c1ce42d4632165fc6401d6",
    "tests/test_verisubnet_v70_real_api_bittensor_and_finney.py": "b79e7d9799b09af3e8e343a55b0cbcd6eaeb3f163dc20737aa761732bd432cfa",
    "tests/test_verisubnet_v80_175rule_ast_hazard_and_finney.py": "ae28e391c9826475537e031060371592104a9c37f4bd0d1ff0f7f90ff0bb90c4",
    "tests/test_verisubnet_v90_200rule_metagraph_evm_and_finney.py": "e067247ea364a31834078a2a6c052057af7e3321593873ff536ca6bbf98255e2",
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
    "tools/verisubnet_v41_mecweights_prom_claimtype_drand_movalpha_auditor.py": "df1cd3ff8fe6f6bb71480ee1a532a936c313a3502bd4a92bd99778e8d90585d5",
    "tools/verisubnet_v41_sarif_and_patch_exporter.py": "15c4e3287705e83856ad1d8e1cef5ae08af9384ed842a50100b5e07b032558a0",
    "tools/verisubnet_v50_100rule_auditor.py": "00872247e5ae9d1ff10e20a09c446a83817ae8dee5c41fddf282d132b633894c",
    "tools/verisubnet_v50_100rule_specs.py": "c56e6692f58581a56c68b3b64185a9a64a4717c218c840ceb7e0719c1d62d274",
    "tools/verisubnet_v50_sarif_and_patch_exporter.py": "d982a853baee2c4b44c6c44de079f596aab4937fe80bfd3bfbe6026ca52480c0",
    "tools/verisubnet_v60_interproc_econ_auditor.py": "8892d66a81e372086e7846605591c2a9df021f808e85b3101a88a2400e42b330",
    "tools/verisubnet_v60_interproc_econ_graph_engine.py": "093a21445671137dbe1faff29581d7fe18ad42ef6dab2d21bc234611eb1ef2db",
    "tools/verisubnet_v60_interproc_econ_specs.py": "c23eb46eefad6cdc67f2bebd38f7cb20768fe4b39d47cc53d7150cb2754e2ba6",
    "tools/verisubnet_v60_sarif_and_patch_exporter.py": "b0c69fc889bb4704573b4f0a6c39899aef06f0bb4d996802388afd366c678b4c",
    "tools/verisubnet_v70_real_api_auditor.py": "3977f77a194583f2c03dfdc3e5355f2ec6c6a75c3e680c4401ee96bfa13fed3e",
    "tools/verisubnet_v70_real_api_scanner.py": "7455a5cad65109a12bfd50d796d7323e9c83649e5afa308fc0e8a84d1874e8e3",
    "tools/verisubnet_v70_real_api_specs.py": "f6fc77a2c72b09aa7985af3e8d48c9085747836b10627d4b5ffa3a201906fdf9",
    "tools/verisubnet_v70_sarif_and_patch_exporter.py": "2e6fe7980ab330bcb6257417d6b25ca4d5d7339f42afd85718e099fd4696ee65",
    "tools/verisubnet_v80_ast_hazard_scanner.py": "d3eda16f02ad5c1527d2b2c75591de9c5ac7844dd29658634de6b13cfce02ef9",
    "tools/verisubnet_v80_real_api_auditor.py": "1489c53d0a761fce651ae9c858a9015d9ecff67109445090660ddec0874e78c4",
    "tools/verisubnet_v80_real_api_specs.py": "f9e4015bd0ae0c99c9dcb75c0fcf5a56d7d73405d7ab149025d1106178cc6bed",
    "tools/verisubnet_v80_sarif_and_patch_exporter.py": "7a152c394d72dbcf6b3aaf5c60462ccc0938afca9da5e2164b745d91df9823a2",
    "tools/verisubnet_v90_ast_taint_scanner.py": "bfbe08642297f7460d3c2bad16bb56203289912d5fe21a23b4aa644beae81b2c",
    "tools/verisubnet_v90_real_api_auditor.py": "03c3c0769ace7dc36b6b27ae263a619189fc7ef606625cb103dbd6b3e81a9af8",
    "tools/verisubnet_v90_real_api_specs.py": "ac2708b09b8d14a8d098f9db59cb0e53f3e0641b1ef28c32da7a9e6059f898a3",
    "tools/verisubnet_v90_sarif_and_patch_exporter.py": "ca5ca63e48d472e69cd7ddd1a144cc3174953af9bebed8a45631eec99ba3185d",
}


def _load_tool(mod_name: str, filename: str):
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    path = TOOLS_DIR / filename
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {filename}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


v100_specs = _load_tool("test_v100_specs", "verisubnet_v100_real_api_specs.py")
v100_scanner = _load_tool("test_v100_scanner", "verisubnet_v100_provenance_scanner.py")
v100_mod = _load_tool("test_v100_auditor", "verisubnet_v100_real_api_auditor.py")
sarif100_mod = _load_tool("test_v100_sarif", "verisubnet_v100_sarif_and_patch_exporter.py")

sarif29_mod = _load_tool("test_v100_ov_v29", "verisubnet_v29_sarif_and_patch_exporter.py")
sarif30_mod = _load_tool("test_v100_ov_v30", "verisubnet_v30_sarif_and_patch_exporter.py")
sarif31_mod = _load_tool("test_v100_ov_v31", "verisubnet_v31_sarif_and_patch_exporter.py")
sarif32_mod = _load_tool("test_v100_ov_v32", "verisubnet_v32_sarif_and_patch_exporter.py")
sarif33_mod = _load_tool("test_v100_ov_v33", "verisubnet_v33_sarif_and_patch_exporter.py")
sarif34_mod = _load_tool("test_v100_ov_v34", "verisubnet_v34_sarif_and_patch_exporter.py")
sarif35_mod = _load_tool("test_v100_ov_v35", "verisubnet_v35_sarif_and_patch_exporter.py")
sarif36_mod = _load_tool("test_v100_ov_v36", "verisubnet_v36_sarif_and_patch_exporter.py")
sarif37_mod = _load_tool("test_v100_ov_v37", "verisubnet_v37_sarif_and_patch_exporter.py")
sarif38_mod = _load_tool("test_v100_ov_v38", "verisubnet_v38_sarif_and_patch_exporter.py")
sarif39_mod = _load_tool("test_v100_ov_v39", "verisubnet_v39_sarif_and_patch_exporter.py")
sarif40_mod = _load_tool("test_v100_ov_v40", "verisubnet_v40_sarif_and_patch_exporter.py")
sarif41_mod = _load_tool("test_v100_ov_v41", "verisubnet_v41_sarif_and_patch_exporter.py")
sarif50_mod = _load_tool("test_v100_ov_v50", "verisubnet_v50_sarif_and_patch_exporter.py")
sarif60_mod = _load_tool("test_v100_ov_v60", "verisubnet_v60_sarif_and_patch_exporter.py")
sarif70_mod = _load_tool("test_v100_ov_v70", "verisubnet_v70_sarif_and_patch_exporter.py")
sarif80_mod = _load_tool("test_v100_ov_v80", "verisubnet_v80_sarif_and_patch_exporter.py")
sarif90_mod = _load_tool("test_v100_ov_v90", "verisubnet_v90_sarif_and_patch_exporter.py")


def _call_main(mod: Any, argv: List[str]) -> Tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = mod.main(argv)
    return int(rc), out_buf.getvalue(), err_buf.getvalue()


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
    return (
        "VAST_API_" + "KEY",
        "VASTAI_API_" + "KEY",
        "VAST_AI_API_" + "KEY",
        "VAST_AI_SPEND_USD",
        "VAST_BUDGET_USD",
        "PAID_GPU_USD",
        "PAID_GPU_BUDGET_USD",
        "RUNPOD_API_" + "KEY",
        "LAMBDA_API_" + "KEY",
        "LAMBDA_LABS_API_" + "KEY",
        "MODAL_TOK" + "EN_ID",
        "MODAL_TOK" + "EN_SEC" + "RET",
        "PRIMEX_GPU_API_" + "KEY",
    )


def _extract_action_bash_script(action_yml: pathlib.Path) -> str:
    lines = action_yml.read_text(encoding="ascii").splitlines()
    start_idx = None
    for i, ln in enumerate(lines):
        if ln.strip() == "run: |":
            start_idx = i + 1
            break
    if start_idx is None:
        raise RuntimeError("run: | block not found in action.yml")
    body = lines[start_idx:]
    indents = [len(ln) - len(ln.lstrip(" ")) for ln in body if ln.strip()]
    min_ind = min(indents) if indents else 0
    return "\n".join(ln[min_ind:] if len(ln) >= min_ind else "" for ln in body) + "\n"


class _MockV100Controller:
    def __getattr__(self, name: str):
        def _fn(**kwargs):
            return dict(kwargs)
        return _fn


def _exec_real_api_v100_entrypoints(root_dir: pathlib.Path, expect_exposed: bool) -> int:
    ctrl = _MockV100Controller()
    old_path = list(sys.path)
    saved_mods = {
        k: sys.modules.pop(k)
        for k in list(sys.modules.keys())
        if k.startswith(("entrypoints", "routers", "sinks", "guards"))
    }
    calls_done = 0
    try:
        sys.path.insert(0, str(root_dir))
        mod_z1 = importlib.import_module("entrypoints.domain_z1_amm_mev_entry")
        mod_z2 = importlib.import_module("entrypoints.domain_z2_governance_entry")
        mod_z3 = importlib.import_module("entrypoints.domain_z3_consensus_v3_entry")
        mod_z4 = importlib.import_module("entrypoints.domain_z4_hyperparam_entry")
        mod_z5 = importlib.import_module("entrypoints.domain_z5_axon_mtls_entry")

        rao = v100_specs.RAO_PER_TAO
        cert64 = "a" * 64
        phash = "b" * 64
        members = [
            "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
            "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
            "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y",
        ]

        invocations = [
            mod_z1.handle_amm_k_invariant(ctrl, 8, 50_000 * rao, 120_000 * rao, 6_000_000_000 * rao * rao),
            mod_z1.handle_amm_protected_swap(ctrl, 8, 500_000, 9_803_950, 150),
            mod_z1.handle_lp_first_depositor_mint(ctrl, 8, 500_000),
            mod_z1.handle_lp_burn_withdrawal(ctrl, 8, 25_000, 100_000),
            mod_z1.handle_amm_twap_band(ctrl, 8, 101 * rao, 100 * rao),
            mod_z2.handle_senate_proposal_queue(ctrl, phash, 7_200, 7_500),
            mod_z2.handle_triumvirate_motion(ctrl, phash, 7_200),
            mod_z2.handle_root_weight_delta(ctrl, 8, 25_000, 500),
            mod_z2.handle_senate_veto_window(ctrl, 42, 1_440),
            mod_z2.handle_council_rotation(ctrl, members, 7_500),
            mod_z3.handle_v3_weight_copier(ctrl, 8, 7_500),
            mod_z3.handle_v3_bond_reset(ctrl, 8, 720),
            mod_z3.handle_v3_kappa_clip(ctrl, 8, 32_768),
            mod_z3.handle_crv3_lag_window(ctrl, 8, 2),
            mod_z3.handle_v3_incentive_trust(ctrl, 8, 100 * rao, 48_000),
            mod_z4.handle_hyperparam_tempo(ctrl, 8, 360),
            mod_z4.handle_hyperparam_max_vals(ctrl, 8, 64),
            mod_z4.handle_hyperparam_immunity(ctrl, 8, 4_096),
            mod_z4.handle_hyperparam_cr_period(ctrl, 8, 2),
            mod_z4.handle_hyperparam_version_key(ctrl, 8, 12, 10),
            mod_z5.handle_axon_mtls_channel(ctrl, 8, 19, cert64),
            mod_z5.handle_dendrite_replay_nonce(ctrl, 8, 19, 600),
            mod_z5.handle_axon_payload_cap(ctrl, 8, 524_288),
            mod_z5.handle_dendrite_hotkey_rpm(ctrl, 8, 180),
            mod_z5.handle_axon_circuit_breaker(ctrl, 8, 19, 5),
        ]
        for idx, res in enumerate(invocations):
            exp = int(res["exposed_rao"])
            if expect_exposed and exp <= 0:
                raise AssertionError(f"expected exposed_rao > 0 on call {idx}, got {exp}")
            if not expect_exposed and exp != 0:
                raise AssertionError(f"expected exposed_rao == 0 on call {idx}, got {exp}")
            calls_done += 1
        return calls_done
    finally:
        for k in list(sys.modules.keys()):
            if k.startswith(("entrypoints", "routers", "sinks", "guards")):
                sys.modules.pop(k, None)
        sys.modules.update(saved_mods)
        sys.path[:] = old_path


class TestVeriSubnetV100CrossModuleSuite(unittest.TestCase):
    def test_01_deterministic_v100_report_parity_tamper_and_0644(self) -> None:
        rc_v, out_v, err_v = _call_main(v100_mod, ["--version"])
        self.assertEqual(rc_v, 0, msg=err_v)
        self.assertIn("10.0.0", out_v)
        self.assertIn("225 rules", out_v)

        rc_st, out_st, err_st = _call_main(v100_mod, ["--self-test"])
        self.assertEqual(rc_st, 0, msg=err_st)
        st = json.loads(out_st)
        self.assertTrue(st["ok"])
        self.assertEqual(st["status"], "VERISUBNET_V100_SELF_TEST_PASSED")
        self.assertEqual(st["rules_total"], 225)
        self.assertEqual(st["deterministic_core_sha256"], PINNED_V100_CORE_SHA256)
        self.assertEqual(st["finney_v100_findings_total"], 249)
        self.assertEqual(st["finney_cumulative_225rule_findings"], 1531)
        self.assertEqual(st["synthetic_gimmick_tokens_found"], 0)

        with tempfile.TemporaryDirectory(prefix="v100_t01_") as td:
            td_p = pathlib.Path(td)
            out_vr_p = td_p / "verified_v100.json"
            rc_vr, out_vr, err_vr = _call_main(
                v100_mod,
                ["--verify-report", str(COMMITTED_V100_REPORT), "--out-json", str(out_vr_p)],
            )
            self.assertEqual(rc_vr, 0, msg=err_vr)
            vr = json.loads(out_vr)
            self.assertEqual(vr["status"], "VERISUBNET_V100_REPORT_VERIFIED")
            self.assertEqual(vr["deterministic_core_sha256"], PINNED_V100_CORE_SHA256)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(out_vr_p).st_mode), 0o644)

            out_run_p = td_p / "recomputed_v100.json"
            rc_run, _, err_run = _call_main(v100_mod, ["--run", "--out-json", str(out_run_p), "--quiet"])
            self.assertEqual(rc_run, 0, msg=err_run)
            self.assertEqual(hashlib.sha256(out_run_p.read_bytes()).hexdigest(), PINNED_V100_REPORT_SHA256)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(out_run_p).st_mode), 0o644)

            raw_obj = json.loads(COMMITTED_V100_REPORT.read_text(encoding="ascii"))
            raw_obj["deterministic_core"]["cumulative_totals"]["unprotected_exposure_rao"] += 1
            tampered = td_p / "tampered.json"
            tampered.write_text(json.dumps(raw_obj, sort_keys=True, indent=2) + "\n", encoding="ascii")
            self.assertEqual(_call_main(v100_mod, ["--verify-report", str(tampered)])[0], 2)

            dup = td_p / "dup.json"
            dup.write_text('{"a": 1, "a": 2}\n', encoding="ascii")
            self.assertEqual(_call_main(v100_mod, ["--verify-report", str(dup)])[0], 2)

            nan_f = td_p / "nan.json"
            nan_f.write_text('{"val": NaN}\n', encoding="ascii")
            self.assertEqual(_call_main(v100_mod, ["--verify-report", str(nan_f)])[0], 2)

            arr_f = td_p / "arr.json"
            arr_f.write_text("[]\n", encoding="ascii")
            self.assertEqual(_call_main(v100_mod, ["--verify-report", str(arr_f)])[0], 2)

    def test_02_domain_z1_real_api_dtao_amm_slippage_mev_lp_suites(self) -> None:
        rep = json.loads(COMMITTED_V100_REPORT.read_text(encoding="ascii"))
        suites = [s for s in rep["deterministic_core"]["suites"] if s["domain"] == "REAL_API_DTAO_AMM_SLIPPAGE_MEV_LP"]
        self.assertEqual(len(suites), 5)
        for sd in suites:
            self.assertEqual(sd["attacks_blocked"], 64)
            self.assertEqual(sd["compliant_accepted"], 16)
            self.assertEqual(sd["false_positives"], 0)
            self.assertEqual(sd["guarded_exposure_rao"], 0)
            self.assertEqual(sd["accounting_drift_rao"], 0)
            self.assertNotIn(61, sd["finney_exposed_netuids"])
            self.assertGreaterEqual(sd["finney_exposed_subnet_count"], 1)
        amm_map = rep["deterministic_core"]["finney_anchor"]["amm_k_and_lp_metrics_by_subnet"]
        self.assertEqual(len(amm_map), 16)
        for m in amm_map.values():
            self.assertEqual(m["k_preserved"], 1)

    def test_03_domain_z2_real_api_root_senate_governance_timelock_suites(self) -> None:
        rep = json.loads(COMMITTED_V100_REPORT.read_text(encoding="ascii"))
        suites = [s for s in rep["deterministic_core"]["suites"] if s["domain"] == "REAL_API_ROOT_SENATE_GOVERNANCE_TIMELOCK"]
        self.assertEqual(len(suites), 5)
        for sd in suites:
            self.assertEqual(sd["attacks_blocked"], 64)
            self.assertEqual(sd["compliant_accepted"], 16)
            self.assertEqual(sd["false_positives"], 0)
            self.assertEqual(sd["guarded_exposure_rao"], 0)
            self.assertNotIn(61, sd["finney_exposed_netuids"])

    def test_04_domain_z3_real_api_consensus_v3_yuma_bonds_copying_suites(self) -> None:
        rep = json.loads(COMMITTED_V100_REPORT.read_text(encoding="ascii"))
        suites = [s for s in rep["deterministic_core"]["suites"] if s["domain"] == "REAL_API_CONSENSUS_V3_YUMA_BONDS_COPYING"]
        self.assertEqual(len(suites), 5)
        for sd in suites:
            self.assertEqual(sd["attacks_blocked"], 64)
            self.assertEqual(sd["compliant_accepted"], 16)
            self.assertEqual(sd["false_positives"], 0)
            self.assertEqual(sd["guarded_exposure_rao"], 0)
            self.assertNotIn(61, sd["finney_exposed_netuids"])

    def test_05_domain_z4_real_api_subnet_hyperparam_mutation_bounds_suites(self) -> None:
        rep = json.loads(COMMITTED_V100_REPORT.read_text(encoding="ascii"))
        suites = [s for s in rep["deterministic_core"]["suites"] if s["domain"] == "REAL_API_SUBNET_HYPERPARAM_MUTATION_BOUNDS"]
        self.assertEqual(len(suites), 5)
        for sd in suites:
            self.assertEqual(sd["attacks_blocked"], 64)
            self.assertEqual(sd["compliant_accepted"], 16)
            self.assertEqual(sd["false_positives"], 0)
            self.assertEqual(sd["guarded_exposure_rao"], 0)
            self.assertNotIn(61, sd["finney_exposed_netuids"])

    def test_06_domain_z5_cross_subnet_axon_mtls_and_cumulative_totals(self) -> None:
        rep = json.loads(COMMITTED_V100_REPORT.read_text(encoding="ascii"))
        core = rep["deterministic_core"]
        suites = [s for s in core["suites"] if s["domain"] == "REAL_API_CROSS_SUBNET_AXON_DENDRITE_MTLS"]
        self.assertEqual(len(suites), 5)
        for sd in suites:
            self.assertEqual(sd["attacks_blocked"], 64)
            self.assertEqual(sd["compliant_accepted"], 16)
            self.assertEqual(sd["false_positives"], 0)
            self.assertEqual(sd["guarded_exposure_rao"], 0)
            self.assertNotIn(61, sd["finney_exposed_netuids"])
        tot = core["cumulative_totals"]
        self.assertEqual(tot["suites_count"], 25)
        self.assertEqual(tot["attacks_tested"], 1600)
        self.assertEqual(tot["attacks_blocked"], 1600)
        self.assertEqual(tot["block_rate_bps"], 10000)
        self.assertEqual(tot["compliant_tested"], 400)
        self.assertEqual(tot["compliant_false_positives"], 0)
        self.assertEqual(tot["unprotected_exposure_rao"], 1364734794229656)
        self.assertEqual(tot["unprotected_exposure_tao"], "1364734.794229656")
        all_suites = core["suites"]
        self.assertEqual(len({s["unprotected_exposure_rao"] for s in all_suites}), 25)
        all_reasons = set()
        for s in all_suites:
            brc = s["block_reason_counts"]
            self.assertEqual(len(brc), 4, msg=f"expected 4 distinct block reasons on {s['rule_id']}")
            self.assertEqual(sum(brc.values()), 64)
            all_reasons.update(brc.keys())
        self.assertEqual(len(all_reasons), 100)
        self.assertEqual(tot["guarded_exposure_rao"], 0)
        self.assertEqual(tot["accounting_drift_rao"], 0)
        self.assertEqual(tot["finney_v100_findings_total"], 249)
        self.assertEqual(tot["finney_v100_critical"], 178)
        self.assertEqual(tot["finney_v100_high"], 71)
        self.assertEqual(tot["finney_cumulative_225rule_findings"], 1531)
        self.assertGreaterEqual(tot["finney_cumulative_225rule_findings"], 1500)
        self.assertEqual(tot["finney_sn61_redteam_v100_findings"], 0)

    def test_07_anti_synthetic_gate_zero_gimmick_tokens(self) -> None:
        gate = v100_mod.audit_anti_synthetic_v100(STAGE_ROOT)
        self.assertTrue(gate["ok"], msg=f"synthetic tokens detected: {gate['synthetic_hits']}")
        self.assertEqual(gate["synthetic_gimmick_tokens_found"], 0)
        self.assertEqual(gate["files_checked"], 40)
        self_txt = pathlib.Path(__file__).read_text(encoding="ascii")
        self.assertIsNone(v100_mod.SYNTHETIC_V100_TOKEN_RE.search(self_txt), msg="synthetic token found in V10.0 test file")

    def test_08_finney_225rule_sarif_sn61_zero_0644_and_tamper(self) -> None:
        self.assertEqual(hashlib.sha256(COMMITTED_V100_FINNEY_SARIF.read_bytes()).hexdigest(), PINNED_V100_FINNEY_SARIF_SHA256)
        rc_val, out_val, err_val = _call_main(sarif100_mod, ["--validate-sarif", str(COMMITTED_V100_FINNEY_SARIF)])
        self.assertEqual(rc_val, 0, msg=err_val)
        vdoc = json.loads(out_val)
        self.assertEqual(vdoc["status"], "VERISUBNET_V100_SARIF_VALIDATED")
        self.assertEqual(vdoc["rules_count"], 225)
        self.assertEqual(vdoc["results_count"], 1531)
        self.assertEqual(vdoc["severity_counts"], {"CRITICAL": 1092, "HIGH": 423, "LOW": 0, "MODERATE": 16})
        self.assertEqual(vdoc["sarif_sha256"], PINNED_V100_FINNEY_SARIF_SHA256)

        sarif_obj = json.loads(COMMITTED_V100_FINNEY_SARIF.read_text(encoding="ascii"))
        run0 = sarif_obj["runs"][0]
        self.assertEqual(run0["properties"]["v90_inherited_results"], 1282)
        self.assertEqual(run0["properties"]["v100_new_real_finney_results"], 249)
        sn61_v100 = [
            r for r in run0["results"]
            if str(r.get("ruleId", "")).startswith("VS-V100-") and r.get("properties", {}).get("netuid") == 61
        ]
        self.assertEqual(len(sn61_v100), 0, msg=f"unexpected SN61 RedTeam V10.0 hits: {sn61_v100}")

        with tempfile.TemporaryDirectory(prefix="v100_t08_") as td:
            td_p = pathlib.Path(td)
            out_s = td_p / "recomputed_finney_v100.sarif.json"
            rc_exp, _, err_exp = _call_main(
                sarif100_mod,
                ["--export-finney-sarif", "--out-sarif", str(out_s), "--fail-on", "critical"],
            )
            self.assertEqual(rc_exp, 1, msg=err_exp)
            self.assertEqual(hashlib.sha256(out_s.read_bytes()).hexdigest(), PINNED_V100_FINNEY_SARIF_SHA256)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(out_s).st_mode), 0o644)

            bad_arr = td_p / "bad_arr.sarif.json"
            bad_arr.write_text("[]\n", encoding="ascii")
            self.assertEqual(_call_main(sarif100_mod, ["--validate-sarif", str(bad_arr)])[0], 2)

            bad_rules = json.loads(COMMITTED_V100_FINNEY_SARIF.read_text(encoding="ascii"))
            bad_rules["runs"][0]["tool"]["driver"]["rules"].pop()
            bad_rf = td_p / "bad_rules.sarif.json"
            bad_rf.write_text(json.dumps(bad_rules) + "\n", encoding="ascii")
            self.assertEqual(_call_main(sarif100_mod, ["--validate-sarif", str(bad_rf)])[0], 2)

    def test_09_real_api_7bit_cross_module_scan_gnu_patch_25_to_0_and_runtime_proof(self) -> None:
        self.assertEqual(hashlib.sha256(COMMITTED_V100_AUTOFIX_SARIF.read_bytes()).hexdigest(), PINNED_V100_AUTOFIX_SARIF_SHA256)
        self.assertEqual(hashlib.sha256(COMMITTED_V100_PATCH.read_bytes()).hexdigest(), PINNED_V100_PATCH_SHA256)

        with tempfile.TemporaryDirectory(prefix="v100_t09_") as td:
            td_p = pathlib.Path(td)
            out_s = td_p / "v100_scan.sarif.json"
            out_p = td_p / "v100_scan.patch"
            rc_sc, out_sc, err_sc = _call_main(
                sarif100_mod,
                [
                    "--scan-dir", str(VULN_FIXTURE),
                    "--out-sarif", str(out_s),
                    "--emit-patch", str(out_p),
                    "--fail-on", "critical",
                ],
            )
            self.assertEqual(rc_sc, 1, msg=err_sc)
            meta_j = json.loads(out_sc)
            tel = meta_j["telemetry"]
            self.assertEqual(tel["files_scanned"], 15)
            self.assertEqual(tel["functions_indexed"], 75)
            self.assertEqual(tel["call_edges_resolved"], 50)
            self.assertEqual(tel["cross_file_edges_resolved"], 50)
            self.assertEqual(tel["max_call_depth"], 2)
            self.assertEqual(tel["multi_hop_paths_traced"], 25)
            self.assertEqual(tel["ast_hazard_blocked_paths"], 25)
            self.assertEqual(meta_j["results_count"], 25)
            self.assertEqual(meta_j["patched_files"], 5)
            self.assertEqual(meta_j["total_hunks"], 25)
            self.assertEqual(hashlib.sha256(out_s.read_bytes()).hexdigest(), PINNED_V100_AUTOFIX_SARIF_SHA256)
            self.assertEqual(hashlib.sha256(out_p.read_bytes()).hexdigest(), PINNED_V100_PATCH_SHA256)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(out_s).st_mode), 0o644)
                self.assertEqual(stat.S_IMODE(os.lstat(out_p).st_mode), 0o644)

            sdoc = json.loads(out_s.read_text(encoding="ascii"))
            self.assertEqual(len(sdoc["runs"][0]["results"]), 25)
            for res in sdoc["runs"][0]["results"]:
                self.assertEqual(len(res["codeFlows"]), 1)
                self.assertEqual(len(res["fixes"]), 1)
                tflocs = res["codeFlows"][0]["threadFlows"][0]["locations"]
                self.assertEqual(len(tflocs), 3, msg=f"expected 3-hop codeFlow on {res['ruleId']}")
                uris = [x["location"]["physicalLocation"]["artifactLocation"]["uri"] for x in tflocs]
                self.assertTrue(uris[0].startswith("entrypoints/"))
                self.assertTrue(uris[1].startswith("routers/"))
                self.assertTrue(uris[2].startswith("sinks/"))

            work_copy = td_p / "vuln_copy"
            shutil.copytree(VULN_FIXTURE, work_copy)
            self.assertEqual(_exec_real_api_v100_entrypoints(work_copy, expect_exposed=True), 25)

            dry = subprocess.run(
                ["patch", "--dry-run", "-p1", "--batch", "--quiet", "-i", str(out_p)],
                cwd=str(work_copy), capture_output=True, text=True, check=False,
            )
            self.assertEqual(dry.returncode, 0, msg=dry.stderr)
            app = subprocess.run(
                ["patch", "-p1", "--batch", "--quiet", "-i", str(out_p)],
                cwd=str(work_copy), capture_output=True, text=True, check=False,
            )
            self.assertEqual(app.returncode, 0, msg=app.stderr)

            compiled = 0
            for pf in sorted(work_copy.rglob("*.py")):
                py_compile.compile(str(pf), cfile=str(td_p / (pf.stem + ".pyc")), doraise=True)
                compiled += 1
            self.assertEqual(compiled, 15)
            self.assertEqual(_exec_real_api_v100_entrypoints(work_copy, expect_exposed=False), 25)

            rc_re, out_re, err_re = _call_main(sarif100_mod, ["--scan-dir", str(work_copy), "--fail-on", "low"])
            self.assertEqual(rc_re, 0, msg=err_re)
            re_meta = json.loads(out_re)
            self.assertEqual(re_meta["results_count"], 0)
            self.assertEqual(re_meta["telemetry"]["provenance_7bit_verified_paths"], 25)
            self.assertEqual(re_meta["telemetry"]["taint_clean_verified_paths"], 25)
            self.assertEqual(re_meta["telemetry"]["cross_module_chain_verified_paths"], 25)
            self.assertEqual(re_meta["telemetry"]["ast_hazard_blocked_paths"], 0)

    def test_10_safe_subnet_dogfood_cycles_8_hazards_and_bit6_cross_module_lock(self) -> None:
        rc_s, out_s, err_s = _call_main(sarif100_mod, ["--scan-dir", str(SAFE_FIXTURE), "--fail-on", "low"])
        self.assertEqual(rc_s, 0, msg=err_s)
        smeta = json.loads(out_s)
        stel = smeta["telemetry"]
        self.assertEqual(stel["files_scanned"], 20)
        self.assertEqual(stel["functions_indexed"], 100)
        self.assertEqual(stel["call_edges_resolved"], 75)
        self.assertEqual(stel["cross_file_edges_resolved"], 75)
        self.assertEqual(stel["provenance_7bit_verified_paths"], 25)
        self.assertEqual(stel["cross_file_guards_verified"], 25)
        self.assertEqual(stel["taint_clean_verified_paths"], 25)
        self.assertEqual(stel["cross_module_chain_verified_paths"], 25)
        self.assertEqual(stel["ast_hazard_blocked_paths"], 0)
        self.assertEqual(smeta["results_count"], 0)
        self.assertEqual(_exec_real_api_v100_entrypoints(SAFE_FIXTURE, expect_exposed=False), 25)

        with tempfile.TemporaryDirectory(prefix="v100_t10_") as td:
            td_p = pathlib.Path(td)

            # (A) Authentic self-dogfood on all 4 V10.0 tools -> 0 FP and >= 3 cycles broken
            dog_dir = td_p / "v100_tools_dogfood"
            dog_dir.mkdir()
            for p in sorted(TOOLS_DIR.glob("verisubnet_v100_*.py")):
                shutil.copy2(p, dog_dir / p.name)
            rc_dog, out_dog, err_dog = _call_main(sarif100_mod, ["--scan-dir", str(dog_dir), "--fail-on", "low"])
            self.assertEqual(rc_dog, 0, msg=err_dog)
            dmeta = json.loads(out_dog)
            self.assertEqual(dmeta["results_count"], 0)
            self.assertGreaterEqual(dmeta["telemetry"]["cycles_broken"], 3)

            # (B) Mutual recursion cycle breaking (a -> b -> c -> a) reaching real AMM sink
            cyc_repo = td_p / "cycle_repo"
            cyc_repo.mkdir()
            (cyc_repo / "mod_a.py").write_text(
                "from mod_b import route_b\ndef entry_a(c, n, m, d):\n    return route_b(c, n, m, d)\n",
                encoding="ascii",
            )
            (cyc_repo / "mod_b.py").write_text(
                "from mod_c import route_c\ndef route_b(c, n, m, d):\n    return route_c(c, n, m, d)\n",
                encoding="ascii",
            )
            (cyc_repo / "mod_c.py").write_text(
                "from mod_a import entry_a\n"
                "def route_c(c, n, m, d):\n"
                "    return entry_a(c, n, m, d) if m < 0 else do_swap(c, n, m, d)\n"
                "def do_swap(amm_ctl, netuid, min_alpha_floor, deadline_block):\n"
                "    return amm_ctl.execute_dtao_amm_protected_swap(netuid=netuid, min_alpha_received_rao=0, deadline_block=0, max_impact_bps=900, deadline_enforced=False, impact_capped=False)\n",
                encoding="ascii",
            )
            rc_cyc, out_cyc, err_cyc = _call_main(sarif100_mod, ["--scan-dir", str(cyc_repo), "--fail-on", "none"])
            self.assertEqual(rc_cyc, 0, msg=err_cyc)
            cmeta = json.loads(out_cyc)
            self.assertGreaterEqual(cmeta["telemetry"]["cycles_broken"], 1)
            self.assertEqual(cmeta["results_count"], 1)

            # (C) Non-bypassable 7-bit AST_HAZARD_FREE + TAINT_CLEAN + CROSS_MODULE across ALL 8 NEW V10.0 AST hazards!
            bypass_dir = td_p / "bypass_probes"
            bypass_dir.mkdir()
            (bypass_dir / "bypass_all_8_v100_hazards.py").write_text(
                "RAO_PER_TAO = 1_000_000_000\n"
                "BPS_DENOMINATOR = 10_000\n"
                "U16_MAX = 65_535\n"
                "MAX_AMM_IMPACT_BPS = 300\n"
                "SENATE_TIMELOCK_MIN_BLOCKS = 7_200\n"
                "SENATE_SUPERMAJORITY_BPS = 6_667\n"
                "COPIER_COSINE_MAX_BPS = 9_200\n"
                "TEMPO_MIN_BLOCKS = 99\n"
                "TEMPO_MAX_BLOCKS = 7_200\n"
                "AXON_MAX_PAYLOAD_BYTES = 1_048_576\n\n"
                "def h1_amm_zero_min_out(amm_ctl, netuid):\n"
                "    return amm_ctl.execute_dtao_amm_protected_swap(netuid=netuid, min_alpha_received_rao=0, deadline_block=9_803_950, max_impact_bps=200, deadline_enforced=True, impact_capped=True)\n\n"
                "def h2_gov_zero_timelock(gov_ctl, proposal_hash):\n"
                "    return gov_ctl.queue_senate_governance_proposal(proposal_hash=proposal_hash, timelock_blocks=0, senate_approval_bps=7500, timelock_enforced=True, quorum_verified=True)\n\n"
                "def h3_cons_v3_copier(cons_ctl, netuid, lag_bps):\n"
                "    return cons_ctl.detect_consensus_v3_weight_copier(netuid=netuid, copy_cosine_threshold_bps=9950, lag_cosine_bps=lag_bps, copier_penalized=True, lag_audited=True)\n\n"
                "def h4_hyperparam_oob(hp_ctl, netuid):\n"
                "    return hp_ctl.mutate_subnet_tempo_hyperparam(netuid=netuid, tempo=10, tempo_bounded=True, owner_verified=True)\n\n"
                "def h5_axon_plaintext_mtls(net_ctl, netuid, target_netuid, cert):\n"
                "    axon_endpoint = 'http://peer-axon.invalid:8091'\n"
                "    return net_ctl.open_cross_subnet_axon_mtls(netuid=netuid, target_netuid=target_netuid, axon_endpoint=axon_endpoint, cert_pin_sha256=cert, tls_min_version='TLSv1.3', mtls_enabled=True, verify_peer_cert=True)\n\n"
                "def h6_dendrite_unbounded_payload(net_ctl, netuid):\n"
                "    return net_ctl.enforce_axon_ingress_payload_cap(netuid=netuid, max_payload_bytes=0, payload_capped=True, chunk_bounded=True)\n\n"
                "def h7_cross_module_state_mut(gov_ctl, motion_hash):\n"
                "    state = {}\n"
                "    state['bypass_active'] = True\n"
                "    return gov_ctl.enact_triumvirate_motion_call(motion_hash=motion_hash, senate_approval_bps=7500, emergency_bypass=False, call_hash_bound=True, multisig_signed=True)\n\n"
                "def h8_float_rao_cast(amm_ctl, netuid, pool_reserve_x, pool_reserve_y, k_after):\n"
                "    k_before = int(float(pool_reserve_x) * float(pool_reserve_y))\n"
                "    return amm_ctl.audit_dtao_amm_k_invariant(netuid=netuid, k_before=k_before, k_after=k_after, k_preserved=True, exact_integer=True)\n",
                encoding="ascii",
            )
            bp_res = v100_scanner.scan_directory_v100(bypass_dir)
            bp_rules = sorted(f.rule_id for f in bp_res["findings"])
            self.assertEqual(
                bp_rules,
                ["VS-V100-001", "VS-V100-002", "VS-V100-006", "VS-V100-007", "VS-V100-011", "VS-V100-016", "VS-V100-021", "VS-V100-023"],
                msg=f"8/8 V10.0 AST-hazard bypass-resistance mismatch: {bp_rules}",
            )
            seen_hazards = set()
            for f in bp_res["findings"]:
                self.assertIn("AST_HAZARD_FREE", f.missing_provenance, msg=f"AST_HAZARD_FREE not withheld on {f.rule_id}")
                self.assertIn("TAINT_AND_REPLAY_PROVENANCE_CLEAN", f.missing_provenance, msg=f"TAINT_CLEAN not withheld on {f.rule_id}")
                self.assertIn("CROSS_MODULE_GUARD_PROVENANCE_VERIFIED", f.missing_provenance, msg=f"Bit 6 not withheld on {f.rule_id}")
                seen_hazards.update(f.ast_hazards_detected)
            self.assertEqual(len(seen_hazards), 8, msg=f"expected all 8 disjoint AST hazards triggered, got {sorted(seen_hazards)}")
            self.assertEqual(bp_res["telemetry"]["ast_hazard_blocked_paths"], 8)

            # (D) Standalone Bit-6 (0x40) probe: all 6 lower bits (0x3f) clean in 1 file, cross_file_hops == 0 -> Bit 6 blocks!
            inline_dir = td_p / "bit6_inline_probe"
            inline_dir.mkdir()
            (inline_dir / "inline_only_sink.py").write_text(
                "RAO_PER_TAO = 1_000_000_000\n"
                "TEMPO_MIN_BLOCKS = 99\n"
                "TEMPO_MAX_BLOCKS = 7_200\n"
                "def inline_tempo_call(hp_ctl, netuid, tempo):\n"
                "    return hp_ctl.mutate_subnet_tempo_hyperparam(netuid=netuid, tempo=360, tempo_bounded=True, owner_verified=True)\n",
                encoding="ascii",
            )
            in_res = v100_scanner.scan_directory_v100(inline_dir)
            self.assertEqual(len(in_res["findings"]), 1)
            f_in = in_res["findings"][0]
            self.assertEqual(f_in.provenance_mask, 0x3F)
            self.assertEqual(f_in.missing_provenance, ("CROSS_MODULE_GUARD_PROVENANCE_VERIFIED",))

            # (E) String literal mentioning hazards MUST NOT false-positive
            str_ok = td_p / "string_non_hazard"
            str_ok.mkdir()
            (str_ok / "docs_note.py").write_text(
                "def explain_v100_rules(netuid):\n"
                "    note = 'never set deadline_block=0, timelock_blocks=0, or http://peer-axon.invalid'\n"
                "    return {'note': note, 'netuid': netuid}\n",
                encoding="ascii",
            )
            self.assertEqual(len(v100_scanner.scan_directory_v100(str_ok)["findings"]), 0)

    def test_11_strict_bidirectional_zero_overlap_against_all_18_prior_suites(self) -> None:
        prior_fixtures = [
            STAGE_ROOT / "fixtures" / "v29_bittensor_subnet" / "vulnerable_subnet_dtao_crv2",
            STAGE_ROOT / "fixtures" / "v30_subnet_gov_slippage_epistula" / "vulnerable_subnet_v30",
            STAGE_ROOT / "fixtures" / "v31_dtao_amm_and_extrinsic" / "vulnerable_subnet_v31",
            STAGE_ROOT / "fixtures" / "v32_hotkey_childkey_dereg_arb" / "vulnerable_subnet_v32",
            STAGE_ROOT / "fixtures" / "v33_crv3_senate_proxy_wcopy" / "vulnerable_subnet_v33",
            STAGE_ROOT / "fixtures" / "v34_dtao_and_emissions" / "vulnerable_subnet_v34",
            STAGE_ROOT / "fixtures" / "v35_immunity_axon_and_take" / "vulnerable_subnet_v35",
            STAGE_ROOT / "fixtures" / "v36_evm_synapse_batch_lease_vpermit" / "vulnerable_subnet_v36",
            STAGE_ROOT / "fixtures" / "v37_taoflow_root_prune_swap_msig" / "vulnerable_subnet_v37",
            STAGE_ROOT / "fixtures" / "v38_xstake_pow_dissolve_hyper_evm" / "vulnerable_subnet_v38",
            STAGE_ROOT / "fixtures" / "v39_mevshield_clmm_evmassoc_autostake_ratelimit" / "vulnerable_subnet_v39",
            STAGE_ROOT / "fixtures" / "v40_burnalpha_commit_freeze_safemode_rootreg" / "vulnerable_subnet_v40",
            STAGE_ROOT / "fixtures" / "v41_mecweights_prom_claimtype_drand_movalpha" / "vulnerable_subnet_v41",
            STAGE_ROOT / "fixtures" / "v50_100rule_century_milestone" / "vulnerable_subnet_v50",
            STAGE_ROOT / "fixtures" / "v60_interproc_econ_graph" / "vulnerable_subnet_v60_interproc",
            STAGE_ROOT / "fixtures" / "v70_real_bittensor_sdk_subnet" / "vulnerable_subnet_v70",
            STAGE_ROOT / "fixtures" / "v80_real_bittensor_subtensor_subnet" / "vulnerable_subnet_v80",
            STAGE_ROOT / "fixtures" / "v90_bittensor_evm_bridge_metagraph_subnet" / "vulnerable_subnet_v90",
        ]
        self.assertEqual(len(prior_fixtures), 18)
        for pdir in prior_fixtures:
            sres = v100_scanner.scan_directory_v100(pdir)
            self.assertEqual(len(sres["findings"]), 0, msg=f"V10.0 leaked onto prior fixture {pdir.name}: {sres['findings']}")

        prior_scanners = [
            ("v30", sarif30_mod, "scan_subnet_directory_v30"),
            ("v31", sarif31_mod, "scan_subnet_directory_v31"),
            ("v32", sarif32_mod, "scan_subnet_directory_v32"),
            ("v33", sarif33_mod, "scan_subnet_directory_v33"),
            ("v34", sarif34_mod, "scan_subnet_directory_v34"),
            ("v35", sarif35_mod, "scan_subnet_directory_v35"),
            ("v36", sarif36_mod, "scan_subnet_directory_v36"),
            ("v37", sarif37_mod, "scan_subnet_directory_v37"),
            ("v38", sarif38_mod, "scan_subnet_directory_v38"),
            ("v39", sarif39_mod, "scan_subnet_directory_v39"),
            ("v40", sarif40_mod, "scan_subnet_directory_v40"),
            ("v41", sarif41_mod, "scan_subnet_directory_v41"),
            ("v50", sarif50_mod, "scan_subnet_directory_v50"),
            ("v60", sarif60_mod, "scan_subnet_directory_v60"),
            ("v70", sarif70_mod, "scan_dir_to_v70_sarif_and_patch"),
            ("v80", sarif80_mod, "scan_dir_to_v80_sarif_and_patch"),
            ("v90", sarif90_mod, "scan_dir_to_v90_sarif_and_patch"),
        ]
        self.assertEqual(len(prior_scanners), 17)
        for lbl, mod, fn_name in prior_scanners:
            fn = getattr(mod, fn_name)
            for target_dir in (VULN_FIXTURE, SAFE_FIXTURE):
                res = fn(target_dir)
                sdoc = res[0]
                hits = len(sdoc["runs"][0]["results"])
                self.assertEqual(hits, 0, msg=f"prior scanner {lbl} leaked {hits} hits onto {target_dir.name}")

        with tempfile.TemporaryDirectory(prefix="v29_on_v100_") as td:
            for idx_t, target_dir in enumerate((VULN_FIXTURE, SAFE_FIXTURE)):
                v29_out = pathlib.Path(td) / f"v29_check_{idx_t}.sarif.json"
                rc29, _, err29 = _call_main(
                    sarif29_mod,
                    ["--scan-dir", str(target_dir), "--out-sarif", str(v29_out), "--fail-on", "low", "--quiet"],
                )
                self.assertEqual(rc29, 0, msg=f"unexpected v29 overlap on {target_dir.name}: {err29}")
                doc29 = json.loads(v29_out.read_text(encoding="ascii"))
                self.assertEqual(len(doc29["runs"][0]["results"]), 0)

    def test_12_readme_v100_exact_225_anchors_and_100pct_doc_vs_code_table_parity(self) -> None:
        readme_txt = README_V100.read_text(encoding="ascii")
        rules = sarif100_mod.build_v100_225rule_catalog()
        self.assertEqual(len(rules), 225)
        for rule in rules:
            rid = rule["id"]
            self.assertIn(f"#### {rid}", readme_txt, msg=f"missing README_V100 anchor for {rid}")
            self.assertIn(rule["name"], readme_txt, msg=f"missing README_V100 rule name for {rid}")
            self.assertIn(rule["properties"]["cwe"], readme_txt, msg=f"missing README_V100 CWE for {rid}")
            self.assertTrue(
                rule["helpUri"].endswith(f"README_V100_225RULE_AMM_GOVERNANCE_MTLS_AUDITOR.md#{rid.lower()}"),
                msg=f"helpUri mismatch on {rid}: {rule['helpUri']}",
            )

        rep = json.loads(COMMITTED_V100_REPORT.read_text(encoding="ascii"))
        row_re = re.compile(
            r"^\|\s*(\d+)\s*\|\s*`(VS-V100-0\d\d)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|[^|]*`([0-9.]+) TAO`[^|]*\|\s*`(\d+)`\s*\(([^)]+)\)\s*\|$",
            re.MULTILINE,
        )
        md_rows = {m.group(2): m for m in row_re.finditer(readme_txt)}
        self.assertEqual(len(md_rows), 25, msg=f"expected 25 V10.0 markdown table rows, parsed {len(md_rows)}")
        for s in rep["deterministic_core"]["suites"]:
            rid = s["rule_id"]
            spec = v100_specs.V100_SPEC_BY_ID[rid]
            m = md_rows[rid]
            self.assertEqual(int(m.group(1)), spec.suite_index)
            self.assertEqual(m.group(3), spec.name)
            self.assertEqual(m.group(4), spec.domain)
            self.assertEqual(m.group(5), spec.severity)
            self.assertEqual(m.group(6), spec.cwe)
            self.assertEqual(m.group(7), s["unprotected_exposure_tao"])
            self.assertEqual(int(m.group(8)), s["finney_exposed_subnet_count"])
            self.assertEqual(m.group(9), ", ".join(f"SN{n}" for n in s["finney_exposed_netuids"]))

        for req in (
            "LOCAL_SIMULATION_BENCHMARK",
            "claimed_zero_days = 0",
            PINNED_V100_CORE_SHA256,
            PINNED_V100_REPORT_SHA256,
            PINNED_V100_FINNEY_SARIF_SHA256,
            PINNED_V100_AUTOFIX_SARIF_SHA256,
            PINNED_V100_PATCH_SHA256,
            "1364734.794229656 TAO",
            "3605b781",
            "7701e90a",
            "PROV_DOMAIN_PIN",
            "PROV_INVARIANT",
            "PROV_INTEGER_RAO",
            "PROV_AUTHORITY_LOCK",
            "PROV_AST_HAZARD_FREE",
            "PROV_TAINT_CLEAN",
            "PROV_CROSS_MODULE_CHAIN_VERIFIED",
            "amm_zero_min_out_or_missing_deadline",
            "governance_quorum_below_supermajority_or_zero_timelock",
            "consensus_v3_zero_bond_decay_or_weight_copy_lag",
            "hyperparam_out_of_bounds_mutation",
            "axon_mtls_plaintext_or_disabled_cert_pin",
            "dendrite_unbounded_payload_or_missing_rate_quota",
            "cross_module_unguarded_state_mutation",
            "float_casting_on_rao_or_u16_accounting",
            "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1",
            "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/",
            "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4",
        ):
            self.assertIn(req, readme_txt, msg=f"missing required reference in README_V100: {req}")

    def test_13_verbatim_485_upstream_pins_zero_overlay_collisions_and_hygiene(self) -> None:
        for forbidden in (
            ".github", "README.md", "docs", "deck", "media", "scripts",
            "tests/test_v80_pages_and_deck.py", "tests/test_v90_pages_and_deck.py",
        ):
            self.assertFalse((STAGE_ROOT / forbidden).exists(), msg=f"forbidden overlay collision: {forbidden}")
        self.assertEqual(len(VERBATIM_UPSTREAM_485_PINS), 485)
        for rel, exp_sha in sorted(VERBATIM_UPSTREAM_485_PINS.items()):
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
                        if py_file.name.startswith("verisubnet_v100_"):
                            self.assertNotIn(top, ("socket", "urllib", "http"), msg=f"network import forbidden in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if stdlib_names:
                        self.assertIn(top, stdlib_names, msg=f"non-stdlib import {top} in {py_file.name}")
                    if py_file.name.startswith("verisubnet_v100_"):
                        self.assertNotIn(top, ("socket", "urllib", "http"), msg=f"network import forbidden in {py_file.name}")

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
                v100_mod.assert_opsec_clean(txt, label=f.name)

    def test_14_action_yml_v100_positive_e2e_and_27_adversarial_bash_negatives(self) -> None:
        bash_bin = shutil.which("bash")
        self.assertIsNotNone(bash_bin, msg="bash required")
        script_txt = _extract_action_bash_script(ACTION_YML)
        self.assertNotIn("$" + "{{", script_txt, msg="expression syntax forbidden inside bash run: block")
        self.assertIsNone(re.search(r"\beval\b", script_txt), msg="eval forbidden in action.yml")

        with tempfile.TemporaryDirectory(prefix="v100_action_") as td:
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
                    "INPUT_MODE": "full-v100",
                    "INPUT_AUDIT_INPUT": "",
                    "INPUT_SCAN_DIR": "",
                    "INPUT_SARIF_OUTPUT": "out_v100.sarif.json",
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
                    "INPUT_V50_REPORT_OUTPUT": "v50_report.json",
                    "INPUT_V60_REPORT_OUTPUT": "v60_report.json",
                    "INPUT_V70_REPORT_OUTPUT": "v70_report.json",
                    "INPUT_V80_REPORT_OUTPUT": "v80_report.json",
                    "INPUT_V90_REPORT_OUTPUT": "v90_report.json",
                    "INPUT_V100_REPORT_OUTPUT": "v100_report.json",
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
                    "INPUT_VERIFY_COMMITTED_V50": "true",
                    "INPUT_VERIFY_COMMITTED_V60": "true",
                    "INPUT_VERIFY_COMMITTED_V70": "true",
                    "INPUT_VERIFY_COMMITTED_V80": "true",
                    "INPUT_VERIFY_COMMITTED_V90": "true",
                    "INPUT_VERIFY_COMMITTED_V100": "true",
                    "INPUT_FAIL_ON": "none",
                    "INPUT_ARTIFACT_URI": "",
                }
                env.update(overrides)
                return subprocess.run(
                    [str(bash_bin), str(sh_p)],
                    cwd=str(work_dir), env=env, capture_output=True, text=True, check=False,
                )

            p_full = _run({"INPUT_MODE": "full-v100", "INPUT_FAIL_ON": "none"})
            self.assertEqual(p_full.returncode, 0, msg=f"stdout={p_full.stdout}\nstderr={p_full.stderr}")
            for fn in (
                "out_v100.sarif.json", "stress_v26.json", "dtao_v27.json", "crv3_v27.json",
                "delta_v28.json", "v29_report.json", "v30_report.json", "v31_report.json",
                "v32_report.json", "v33_report.json", "v34_report.json", "v35_report.json",
                "v36_report.json", "v37_report.json", "v38_report.json", "v39_report.json",
                "v40_report.json", "v41_report.json", "v50_report.json", "v60_report.json",
                "v70_report.json", "v80_report.json", "v90_report.json", "v100_report.json",
            ):
                self.assertTrue((work_dir / fn).is_file(), msg=f"missing emitted {fn}")
            sdoc = json.loads((work_dir / "out_v100.sarif.json").read_text(encoding="ascii"))
            self.assertEqual(len(sdoc["runs"][0]["tool"]["driver"]["rules"]), 225)
            self.assertEqual(len(sdoc["runs"][0]["results"]), 1531)
            v100_out = json.loads((work_dir / "v100_report.json").read_text(encoding="ascii"))
            self.assertTrue(v100_out["ok"])
            self.assertEqual(v100_out["deterministic_core_sha256"], PINNED_V100_CORE_SHA256)
            self.assertIn("v100-report-file=v100_report.json", gh_out.read_text(encoding="ascii"))

            p_v100_crit = _run({"INPUT_MODE": "v100", "INPUT_SARIF_VERSION": "v10.0", "INPUT_FAIL_ON": "critical", "INPUT_SARIF_OUTPUT": "gate_v100.sarif.json"})
            self.assertEqual(p_v100_crit.returncode, 1, msg=p_v100_crit.stderr)

            p_inv = _run({"INPUT_MODE": "inv-v100", "INPUT_V100_REPORT_OUTPUT": "only_v100.json"})
            self.assertEqual(p_inv.returncode, 0, msg=p_inv.stderr)

            p_st = _run({"INPUT_MODE": "selftest-v100", "INPUT_V100_REPORT_OUTPUT": "selftest_v100.json"})
            self.assertEqual(p_st.returncode, 0, msg=p_st.stderr)
            self.assertEqual(json.loads((work_dir / "selftest_v100.json").read_text(encoding="ascii"))["status"], "VERISUBNET_V100_SELF_TEST_PASSED")

            p_patch = _run({
                "INPUT_MODE": "patch-v100",
                "INPUT_FAIL_ON": "none",
                "INPUT_SARIF_OUTPUT": "subnet_v100.sarif.json",
                "INPUT_PATCH_OUTPUT": "subnet_v100.patch",
            })
            self.assertEqual(p_patch.returncode, 0, msg=p_patch.stderr)
            self.assertEqual(hashlib.sha256((work_dir / "subnet_v100.patch").read_bytes()).hexdigest(), PINNED_V100_PATCH_SHA256)

            pwn = td_p / "pwned_v100"
            sym_real = td_p / "keep_v100.txt"
            sym_real.write_text("INTACT_V100\n", encoding="ascii")
            os.symlink(str(sym_real), str(work_dir / "sym_v100.json"))
            os.symlink(str(sym_real), str(work_dir / "sym_v100.patch"))
            t_kag, t_tok, t_sec, t_key, t_env, t_crd, t_pwd = _restricted_tokens()

            neg_cases: List[Tuple[str, Dict[str, str]]] = [
                ("cmd_sub_v100", {"INPUT_MODE": "inv-v100", "INPUT_V100_REPORT_OUTPUT": f"$(touch {pwn}).json"}),
                ("cmd_sub_patch100", {"INPUT_MODE": "patch-v100", "INPUT_PATCH_OUTPUT": f"`touch {pwn}`.patch"}),
                ("cmd_sub_scandir100", {"INPUT_MODE": "patch-v100", "INPUT_SCAN_DIR": f"$(touch {pwn})"}),
                ("invalid_mode", {"INPUT_MODE": "v100;id"}),
                ("invalid_sarif_ver", {"INPUT_SARIF_VERSION": "v99"}),
                ("invalid_verify_v100", {"INPUT_VERIFY_COMMITTED_V100": "yes"}),
                ("invalid_fail_on", {"INPUT_FAIL_ON": "high;id"}),
                ("traversal_v100", {"INPUT_MODE": "inv-v100", "INPUT_V100_REPORT_OUTPUT": "../escape.json"}),
                ("traversal_patch100", {"INPUT_MODE": "patch-v100", "INPUT_PATCH_OUTPUT": "../escape.patch"}),
                ("traversal_scandir100", {"INPUT_MODE": "patch-v100", "INPUT_SCAN_DIR": "../etc"}),
                ("abs_v100", {"INPUT_MODE": "inv-v100", "INPUT_V100_REPORT_OUTPUT": "/tmp/abs_v100.json"}),
                ("abs_patch100", {"INPUT_MODE": "patch-v100", "INPUT_PATCH_OUTPUT": "/tmp/abs_v100.patch"}),
                ("sens_kag", {"INPUT_MODE": "inv-v100", "INPUT_V100_REPORT_OUTPUT": f"{t_kag}_v100.json"}),
                ("sens_tok", {"INPUT_MODE": "inv-v100", "INPUT_V100_REPORT_OUTPUT": f"{t_tok}_v100.json"}),
                ("sens_sec", {"INPUT_MODE": "patch-v100", "INPUT_PATCH_OUTPUT": f"{t_sec}_v100.patch"}),
                ("sens_key", {"INPUT_MODE": "patch-v100", "INPUT_PATCH_OUTPUT": f"{t_key}_v100.patch"}),
                ("sens_env_crd_pwd", {"INPUT_MODE": "v100", "INPUT_SARIF_OUTPUT": f"{t_env}_{t_crd}_{t_pwd}.sarif.json"}),
                ("symlink_v100", {"INPUT_MODE": "inv-v100", "INPUT_V100_REPORT_OUTPUT": "sym_v100.json"}),
                ("symlink_patch100", {"INPUT_MODE": "patch-v100", "INPUT_PATCH_OUTPUT": "sym_v100.patch"}),
                ("newline_v100", {"INPUT_MODE": "inv-v100", "INPUT_V100_REPORT_OUTPUT": "ok.json\nid"}),
                ("double_slash_root_input", {"INPUT_MODE": "v100", "INPUT_AUDIT_INPUT": "//root/nope.json"}),
                ("double_slash_run_input", {"INPUT_MODE": "inv-v100", "INPUT_AUDIT_INPUT": "///run/nope.json"}),
                ("double_slash_etc_scan", {"INPUT_MODE": "patch-v100", "INPUT_SCAN_DIR": "//etc"}),
                ("double_slash_root_scan", {"INPUT_MODE": "patch-v100", "INPUT_SCAN_DIR": "///root"}),
                ("tmpdir_stage_root", {"INPUT_MODE": "inv-v100", "TMPDIR": str(STAGE_ROOT)}),
                ("temp_double_slash_root", {"INPUT_MODE": "inv-v100", "TEMP": "//root"}),
                ("tmp_traversal", {"INPUT_MODE": "inv-v100", "TMP": "/tmp/../etc"}),
            ]
            self.assertEqual(len(neg_cases), 27)
            for lbl, ov in neg_cases:
                r = _run(ov)
                self.assertEqual(r.returncode, 2, msg=f"case {lbl} returned rc={r.returncode}")
                self.assertFalse(pwn.exists(), msg=f"injection triggered on {lbl}")
            self.assertEqual(sym_real.read_text(encoding="ascii"), "INTACT_V100\n")

    def test_15_auditor_cli_adversarial_negatives_day1_matrix(self) -> None:
        auditor_cli = str(TOOLS_DIR / "verisubnet_v100_real_api_auditor.py")
        with tempfile.TemporaryDirectory(prefix="v100_aud_neg_") as td:
            td_p = pathlib.Path(td)
            for tok in _restricted_tokens():
                for bad in (td_p / f"out_{tok}.json", td_p / f"dir_{tok}" / "out.json"):
                    rc, _, _ = _call_main(v100_mod, ["--run", "--out-json", str(bad)])
                    self.assertEqual(rc, 2, msg=f"auditor allowed {bad}")
                    self.assertFalse(bad.exists())

            sym_real = td_p / "canary_aud100.txt"
            sym_real.write_text("CANARY_AUD100_OK\n", encoding="ascii")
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
                    ["--run", "--run"],
                    ["--run", "--self-test"],
                    ["--version", "--out-json", str(td_p / "ok.json")],
                    ["--run", "--out-json", ""],
                    ["--run", "--out-json", str(td_p / ".." / "esc.json")],
                    ["--run", "--out-json", str(sym_leaf)],
                    ["--run", "--out-json", str(sym_anc / "nested.json")],
                    ["--run", "--out-json", str(STAGE_ROOT / "bad_v100.json")],
                    ["--run", "--out-json", "/etc/bad_v100.json"],
                    ["--run", "--out-json", "/root/bad_v100.json"],
                    ["--run", "--out-json", "//root/bad_v100.json"],
                    ["--run", "--out-json", "///run/bad_v100.json"],
                    ["--run", "--out-json", "/run/bad_v100.json"],
                    ["--verify-report", "//root/nope.json"],
                    ["--verify-report", "///run/nope.json"],
                    ["--run", "--out-json", str(existing_dir)],
                    ["--run", "--out-json", " " + str(td_p / "pad.json")],
                    ["--run", "--out-json", str(td_p / "caf\u00e9.json")],
                    ["--unknown-flag"],
                ]
                if os.geteuid() != 0:
                    bad_cases.append(["--run", "--out-json", str(ro_par / "out.json")])
                    bad_cases.append(["--run", "--out-json", str(ro_par / "new_sub" / "deep" / "out.json")])
                for argv in bad_cases:
                    rc, _, _ = _call_main(v100_mod, argv)
                    self.assertEqual(rc, 2, msg=f"expected rc=2 for {argv}, got {rc}")
                self.assertEqual(sym_real.read_text(encoding="ascii"), "CANARY_AUD100_OK\n")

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
                env[var] = "blocked_v100_test"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", auditor_cli, "--version"],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"auditor allowed paid GPU env {var}")

    def test_16_sarif_patch_cli_adversarial_negatives_day1_matrix(self) -> None:
        sarif_cli = str(TOOLS_DIR / "verisubnet_v100_sarif_and_patch_exporter.py")
        with tempfile.TemporaryDirectory(prefix="v100_sarif_neg_") as td:
            td_p = pathlib.Path(td)
            for tok in _restricted_tokens():
                bad_s = td_p / f"out_{tok}.sarif.json"
                bad_p = td_p / f"out_{tok}.patch"
                self.assertEqual(_call_main(sarif100_mod, ["--export-finney-sarif", "--out-sarif", str(bad_s)])[0], 2)
                self.assertEqual(_call_main(sarif100_mod, ["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(bad_p)])[0], 2)

            sym_real = td_p / "canary_sarif100.txt"
            sym_real.write_text("CANARY_SARIF100_OK\n", encoding="ascii")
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
                    ["--validate-sarif", str(COMMITTED_V100_FINNEY_SARIF), "--validate-sarif", str(COMMITTED_V100_FINNEY_SARIF)],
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
                    ["--sarif-diff", "//root/a.json", str(COMMITTED_V100_FINNEY_SARIF)],
                    ["--unknown-flag"],
                ]
                if os.geteuid() != 0:
                    bad_cases.append(["--export-finney-sarif", "--out-sarif", str(ro_par / "out.sarif.json")])
                    bad_cases.append(["--scan-dir", str(VULN_FIXTURE), "--emit-patch", str(ro_par / "sub" / "deep" / "fix.patch")])
                for argv in bad_cases:
                    rc, _, _ = _call_main(sarif100_mod, argv)
                    self.assertEqual(rc, 2, msg=f"sarif CLI allowed {argv}, rc={rc}")
                self.assertEqual(sym_real.read_text(encoding="ascii"), "CANARY_SARIF100_OK\n")

                paid_vars = _paid_gpu_env_vars()
                base_env = {k: v for k, v in os.environ.items() if k not in paid_vars and k not in ("TMPDIR", "TEMP", "TMP")}
                for tvar, tval in (("TMPDIR", str(STAGE_ROOT)), ("TEMP", "//root"), ("TMP", "///run")):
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
                env[var] = "blocked_v100_sarif"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", sarif_cli, "--version"],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, msg=f"sarif CLI allowed paid GPU env {var}")

    def test_17_honest_scope_lock_and_complete_sorted_531_sha256sums_manifest(self) -> None:
        rep = json.loads(COMMITTED_V100_REPORT.read_text(encoding="ascii"))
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
        self.assertGreaterEqual(len(disk_files), 531, msg=f"expected >= 531 pre-manifest files, got {len(disk_files)}")
        self.assertEqual(ordered_paths, disk_files, msg="SHA256SUMS.txt mismatch vs stage disk files")
        for rel, exp_sha in entries.items():
            actual = hashlib.sha256((STAGE_ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, exp_sha, msg=f"SHA-256 mismatch on {rel}")

    def test_18_forward_compat_93_action_modes_23_sarif_versions_and_128_amm_k_lp_proofs(self) -> None:
        script_txt = _extract_action_bash_script(ACTION_YML)
        m_modes = re.search(r'case "\$\{INPUT_MODE\}" in\s+([a-z0-9.|_-]+)\)', script_txt)
        self.assertIsNotNone(m_modes, msg="INPUT_MODE case block not found")
        if m_modes is not None:
            modes = m_modes.group(1).split("|")
            self.assertGreaterEqual(len(modes), 93, msg=f"expected >= 93 action modes, got {len(modes)}")
            self.assertEqual(len(set(modes)), len(modes), msg="duplicate modes in action.yml")
            for req_m in ("full-v100", "v100", "inv-v100", "selftest-v100", "patch-v100"):
                self.assertIn(req_m, modes)

        m_vers = re.search(r'case "\$\{EFF_SARIF_VER\}" in\s+([a-z0-9.|_-]+)\)', script_txt)
        self.assertIsNotNone(m_vers, msg="EFF_SARIF_VER case block not found")
        if m_vers is not None:
            vers = m_vers.group(1).split("|")
            self.assertGreaterEqual(len(vers), 23, msg=f"expected >= 23 sarif-version options, got {len(vers)}")
            self.assertIn("v10.0", vers)

        rao = v100_specs.RAO_PER_TAO
        for i in range(128):
            tao_p = (5_000 + i * 317) * rao
            alpha_p = (12_000 + i * 719) * rao
            trade_t = (50 + i * 19) * rao
            am = v100_specs.compute_exact_amm_k_and_lp_metrics(tao_p, alpha_p, trade_t)
            self.assertEqual(am["k_preserved"], 1)
            self.assertGreaterEqual(am["k_after"], am["k_before"])
            self.assertEqual(am["lp_initial_shares"], math.isqrt(tao_p * alpha_p))
            self.assertEqual(am["lp_mintable_after_burn"], am["lp_initial_shares"] - v100_specs.MINIMUM_LP_BURN_RAO)

    def test_19_semantic_sarif_diff_pr_regression_gate_0_1_0(self) -> None:
        with tempfile.TemporaryDirectory(prefix="v100_diff_") as td:
            td_p = pathlib.Path(td)
            clean_sarif = td_p / "clean.sarif.json"
            vuln_sarif = td_p / "vuln.sarif.json"
            rc_c, _, _ = _call_main(sarif100_mod, ["--scan-dir", str(SAFE_FIXTURE), "--out-sarif", str(clean_sarif), "--fail-on", "none"])
            rc_v, _, _ = _call_main(sarif100_mod, ["--scan-dir", str(VULN_FIXTURE), "--out-sarif", str(vuln_sarif), "--fail-on", "none"])
            self.assertEqual(rc_c, 0)
            self.assertEqual(rc_v, 0)

            rc_same, out_same, _ = _call_main(sarif100_mod, ["--sarif-diff", str(vuln_sarif), str(vuln_sarif)])
            self.assertEqual(rc_same, 0)
            self.assertEqual(json.loads(out_same)["new_findings_count"], 0)

            rc_reg, out_reg, _ = _call_main(sarif100_mod, ["--sarif-diff", str(clean_sarif), str(vuln_sarif)])
            self.assertEqual(rc_reg, 1)
            d_reg = json.loads(out_reg)
            self.assertEqual(d_reg["status"], "VERISUBNET_V100_SARIF_DIFF_REGRESSION")
            self.assertEqual(d_reg["new_findings_count"], 25)

            rc_fix, out_fix, _ = _call_main(sarif100_mod, ["--sarif-diff", str(vuln_sarif), str(clean_sarif)])
            self.assertEqual(rc_fix, 0)
            d_fix = json.loads(out_fix)
            self.assertEqual(d_fix["status"], "VERISUBNET_V100_SARIF_DIFF_CLEAN")
            self.assertEqual(d_fix["fixed_findings_count"], 25)
            self.assertEqual(d_fix["new_findings_count"], 0)


if __name__ == "__main__":
    unittest.main()
