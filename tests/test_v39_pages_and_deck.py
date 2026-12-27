#!/usr/bin/env python3
"""Clean-room unit & adversarial firewall tests for VeriSubnet V3.9.0 Pages & Deck (300+ Finney Findings Milestone)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional

STAGE_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from build_v39_pages_data import (  # noqa: E402
    FORBIDDEN_OUT_TOKENS,
    FORBIDDEN_PAID_GPU_ENV_KEYS,
    PINNED_UPSTREAM_SHAS,
    verify_bundle,
)
from generate_v39_deck_and_figures import (  # noqa: E402
    build_deck_html,
    build_fig1_svg,
    build_fig2_svg,
    scan_public_jargon,
)
from verify_v39_pages_and_deck import (  # noqa: E402
    audit_strict_csp_html_js,
    verify_stage,
)


def _run_py(
    script: Path,
    args: List[str],
    env_extra: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    for k in FORBIDDEN_PAID_GPU_ENV_KEYS:
        env.pop(k, None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-O", "-B", "-W", "error", str(script), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


class TestVeriSubnetV39PagesAndDeck(unittest.TestCase):
    def test_01_live_stage_verification_passes(self) -> None:
        res = verify_stage(STAGE_ROOT, skip_sha256sums=False)
        self.assertTrue(res["ok"], f"Live stage audit failed: {res['errors']}")
        self.assertEqual(res["status"], "VERISUBNET_V39_PAGES_AND_DECK_VERIFIED")
        self.assertTrue(res["zero_core_collisions"])
        self.assertEqual(res["verbatim_assets_verified"], 6)
        self.assertEqual(res["fig1"]["width"], 3600)
        self.assertEqual(res["fig1"]["height"], 2100)
        self.assertEqual(res["fig1"]["phys"], [11811, 11811, 1])
        self.assertEqual(res["fig2"]["width"], 3600)
        self.assertEqual(res["fig2"]["height"], 2100)
        self.assertEqual(res["fig2"]["phys"], [11811, 11811, 1])
        self.assertEqual(res["deck_pdf"]["pages"], 10)
        self.assertTrue(res["deck_pdf"]["page_size_1440x810_ok"])
        self.assertEqual(res["deck_pdf"]["raw_image_xobjects"], 0)
        self.assertEqual(res["deck_pdf"]["flate_image_xobjects"], 0)
        self.assertEqual(res["deck_pdf"]["pdfimages_count"], 0)
        self.assertEqual(res["deck_pdf"]["missing_uris"], [])
        self.assertTrue(res["deck_pdf"]["text_checks_ok"])

    def test_02_exact_integer_rao_and_v39_5suite_metrics_recomputation(self) -> None:
        data_p = STAGE_ROOT / "docs" / "data" / "v39_portal_data.json"
        bundle = json.loads(data_p.read_text(encoding="ascii"))
        summary = verify_bundle(bundle)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["v39_total_attacks_blocked"], 320)
        self.assertEqual(summary["v39_total_compliant_accepted"], 80)
        self.assertEqual(summary["v39_total_unguarded_rao"], 125195700588169)
        self.assertEqual(summary["v39_total_guarded_loss_rao"], 0)
        self.assertEqual(summary["v39_mev_shield_unguarded_rao"], 23385515128421)
        self.assertEqual(summary["v39_clmm_unguarded_rao"], 27763581440296)
        self.assertEqual(summary["v39_associate_evm_unguarded_rao"], 27796035642610)
        self.assertEqual(summary["v39_autostake_unguarded_rao"], 24886516835825)
        self.assertEqual(summary["v39_ratelimit_unguarded_rao"], 21364051541017)
        self.assertEqual(summary["v39_secp256k1_high_s_blocked"], 64)
        self.assertTrue(summary["v39_sn61_clean"])
        self.assertEqual(summary["sarif_rules"], 67)
        self.assertEqual(summary["sarif_findings"], 305)
        self.assertEqual(summary["autofix_findings_before_after"], [5, 0])
        self.assertEqual(summary["benchmark_classification"], "LOCAL_SIMULATION_BENCHMARK")

        # Tamper 1 rao in associate_evm_key -> fail closed
        bad = copy.deepcopy(bundle)
        bad["v39_associate_evm_key_eip712"]["unguarded_associate_evm_key_rao"] = (
            int(bad["v39_associate_evm_key_eip712"]["unguarded_associate_evm_key_rao"]) + 1
        )
        with self.assertRaises(ValueError):
            verify_bundle(bad)

        # Tamper zero_socket_dns_lookups True -> False -> fail closed
        bad2 = copy.deepcopy(bundle)
        bad2["v39_associate_evm_key_eip712"]["zero_socket_dns_lookups"] = False
        with self.assertRaises(ValueError):
            verify_bundle(bad2)

        # Tamper honest disclosure -> fail closed
        bad3 = copy.deepcopy(bundle)
        bad3["honest_scope_disclosure"]["live_mainnet_tao_claimed"] = True
        with self.assertRaises(ValueError):
            verify_bundle(bad3)

        bad4 = copy.deepcopy(bundle)
        bad4["honest_scope_disclosure"]["claimed_zero_days"] = 1
        with self.assertRaises(ValueError):
            verify_bundle(bad4)

        bad5 = copy.deepcopy(bundle)
        bad5["honest_scope_disclosure"]["testnet_deployed"] = True
        with self.assertRaises(ValueError):
            verify_bundle(bad5)

    def test_03_canary_mutation_proves_zero_hardcoded_metrics_in_figures_and_deck(self) -> None:
        data_p = STAGE_ROOT / "docs" / "data" / "v39_portal_data.json"
        bundle = json.loads(data_p.read_text(encoding="ascii"))
        mut = copy.deepcopy(bundle)
        mut["v39_mev_shield_encrypted"]["unguarded_mev_shield_rao"] = 5555550000000
        mut["v39_dtao_clmm_liquidity"]["unguarded_clmm_position_rao"] = 1111110000000
        mut["v39_associate_evm_key_eip712"]["unguarded_associate_evm_key_rao"] = 2222220000000
        mut["v39_auto_stake_and_unstake_all"]["unguarded_auto_stake_rao"] = 3333330000000
        mut["v39_start_call_and_rate_limits"]["unguarded_start_call_rate_limit_rao"] = 4444440000000
        mut["v39_associate_evm_key_eip712"]["secp256k1_high_s_blocked"] = 77
        mut["v39_summary"]["total_unguarded_rao"] = "99999990000000"
        mut["sarif"]["total_findings"] = 399
        mut["v39_subnet_autofix"]["vulnerable_fixture_findings_before"] = 7

        f1 = build_fig1_svg(mut)
        f2 = build_fig2_svg(mut)
        dk = build_deck_html(mut, f1, f2)

        self.assertIn("5,555.55", f1)
        self.assertIn("1,111.11", f1)
        self.assertIn("2,222.22", f1)
        self.assertIn("3,333.33", f1)
        self.assertIn("4,444.44", f2)
        self.assertIn("399 Findings", f2)
        self.assertIn("7 -&gt; 0", f2)
        self.assertIn("99,999.99", dk)
        self.assertIn("3,333.33", dk)
        self.assertIn("77/64", dk)

    def test_04_strict_csp_negative_checks_and_zero_raw_backticks(self) -> None:
        html_ok = (STAGE_ROOT / "docs" / "index.html").read_text(encoding="ascii")
        js_ok = (STAGE_ROOT / "docs" / "app.js").read_text(encoding="ascii")
        self.assertEqual(audit_strict_csp_html_js(html_ok, js_ok), [])

        bad_cases = [
            (html_ok + "<script>alert(1)</script>", js_ok),
            (html_ok + "<style>body{color:red}</style>", js_ok),
            (html_ok.replace("<body>", '<body style="color:red">'), js_ok),
            (html_ok.replace("<body>", '<body onclick="x()">'), js_ok),
            (html_ok + "<p>raw `backtick` leak</p>", js_ok),
            (html_ok + '<script src="https://cdn.example.com/a.js"></script>', js_ok),
            (html_ok, js_ok + "\ndocument.body.innerHTML = 'x';\n"),
            (html_ok, js_ok + "\neval('1+1');\n"),
            (html_ok, js_ok + "\nconst u = 'https://example.invalid/';\n"),
        ]
        for h_bad, j_bad in bad_cases:
            errs = audit_strict_csp_html_js(h_bad, j_bad)
            self.assertGreater(len(errs), 0, "Expected Strict-CSP violation to be rejected.")

    def test_05_zero_core_video_v38_collision_and_readme_parity_drift_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs39_coll_") as td:
            dst = Path(td) / "stage"
            shutil.copytree(STAGE_ROOT, dst)
            for coll_name in (
                "README.md",
                "action.yml",
                "README_V39_MEVSHIELD_CLMM_EVMASSOC_AUTOSTAKE_RATELIMIT.md",
                "README_V35_150S_DEMO_VIDEO.md",
                "README_V38_60S_SHOWCASE_VIDEO.md",
                "README_V38_PAGES_AND_DECK.md",
            ):
                (dst / coll_name).write_text("# forbidden overlay collision\n", encoding="ascii")
                res_a = verify_stage(dst, skip_sha256sums=True)
                self.assertFalse(res_a["ok"])
                self.assertFalse(res_a["zero_core_collisions"])
                (dst / coll_name).unlink()

            rm = dst / "README_V39_PAGES_AND_DECK.md"
            rm.write_text(
                rm.read_text(encoding="ascii").replace(
                    PINNED_UPSTREAM_SHAS["v39_subnet_autofix_patch_sha256"],
                    "0" * 64,
                ),
                encoding="ascii",
            )
            res_b = verify_stage(dst, skip_sha256sums=True)
            self.assertFalse(res_b["ok"])
            self.assertTrue(any("patch_sha" in e for e in res_b["errors"]))

    def test_06_public_jargon_and_pending_token_leak_detector(self) -> None:
        samples = [
            "internal note " + "#" + "11482",
            "assigned to " + "t4" + "-design-ops",
            "host path /opt/" + "bounty" + "_vps/work/",
            "hash is " + "FIG1_SHA_" + "PENDING",
            "marker " + "PENDING_" + "V39",
            "timestamp 18:30 " + "gio " + "VN",
        ]
        for s in samples:
            hits = scan_public_jargon({"probe": s})
            self.assertGreater(len(hits), 0, f"Expected jargon detector to catch: {s}")

    def test_07_adversarial_cli_firewall_symlinks_prefixes_ro_parent_tmpdir_and_13_paid_gpu(self) -> None:
        builder = SCRIPTS_DIR / "build_v39_pages_data.py"
        gen = SCRIPTS_DIR / "generate_v39_deck_and_figures.py"
        e2e = SCRIPTS_DIR / "playwright_e2e_v39_pages.py"
        verifier = SCRIPTS_DIR / "verify_v39_pages_and_deck.py"

        with tempfile.TemporaryDirectory(prefix="vs39_adv_") as td:
            tdir = Path(td)
            victim = tdir / "victim.txt"
            victim.write_text("DO_NOT_OVERWRITE_V39\n", encoding="ascii")
            sym_file = tdir / "sym_out.json"
            os.symlink(victim, sym_file)
            sym_dir = tdir / "sym_dir"
            os.symlink(tdir, sym_dir)

            ro_parent = tdir / "ro_parent"
            ro_parent.mkdir(mode=0o755)
            os.chmod(ro_parent, 0o555)
            non_docs = tdir / "empty_dir"
            non_docs.mkdir(mode=0o755)

            neg_count = 0
            try:
                # 1. Symlink target & symlink ancestor across all 4 scripts (8 cases)
                for sc, base_args in (
                    (verifier, ["--out-json", str(sym_file)]),
                    (verifier, ["--out-json", str(sym_dir / "nested.json")]),
                    (builder, ["--verify-only", "--out-json", str(sym_file)]),
                    (builder, ["--verify-only", "--out-json", str(sym_dir / "nested.json")]),
                    (gen, ["--out-dir", str(tdir / "ok_dir"), "--out-json", str(sym_file)]),
                    (gen, ["--out-dir", str(sym_dir)]),
                    (e2e, ["--out-json", str(sym_file)]),
                    (e2e, ["--out-json", str(sym_dir / "nested.json")]),
                ):
                    p = _run_py(sc, base_args)
                    self.assertEqual(p.returncode, 2, f"Expected rc=2 for symlink {sc.name} {base_args}: {p.stderr}")
                    self.assertNotIn("Traceback", p.stderr)
                    neg_count += 1

                # 2. Path traversal '..' & in-stage write without opt-in (6 cases)
                for sc, base_args in (
                    (verifier, ["--out-json", "../escape.json"]),
                    (verifier, ["--out-json", str(STAGE_ROOT / "escape.json")]),
                    (builder, ["--verify-only", "--out-json", "../escape.json"]),
                    (builder, ["--verify-only", "--out-json", str(STAGE_ROOT / "escape.json")]),
                    (gen, ["--out-dir", str(STAGE_ROOT)]),
                    (e2e, ["--out-json", str(STAGE_ROOT / "escape.json")]),
                ):
                    p = _run_py(sc, base_args)
                    self.assertEqual(p.returncode, 2, f"Expected rc=2 for traversal/stage {sc.name} {base_args}")
                    self.assertNotIn("Traceback", p.stderr)
                    neg_count += 1

                # 3. Pre-lstat PROTECTED_SYS_PREFIXES incl. /root, //root, ///run across ALL 4 scripts (15 cases)
                for bad_sys in (
                    "/etc/vs39.json",
                    "/opt/vs39.json",
                    "/root/vs39.json",
                    "//root/vs39.json",
                    "///run/vs39.json",
                    "/proc/vs39.json",
                    "/usr/vs39.json",
                    "/var/vs39.json",
                ):
                    p = _run_py(verifier, ["--out-json", bad_sys])
                    self.assertEqual(p.returncode, 2, f"Expected rc=2 for protected prefix {bad_sys}")
                    self.assertNotIn("Traceback", p.stderr)
                    neg_count += 1

                for sc, bad_in_args in (
                    (verifier, ["--stage-dir", "/root/unreadable"]),
                    (verifier, ["--stage-dir", "//root/unreadable"]),
                    (e2e, ["--docs-dir", "/root/unreadable"]),
                    (e2e, ["--docs-dir", "///run/unreadable"]),
                    (e2e, ["--docs-dir", str(non_docs)]),
                    (builder, ["--v39-stage", "//root/unreadable", "--v38-pages-stage", str(non_docs)]),
                    (gen, ["--portal-data", "//root/x.json", "--out-dir", str(tdir / "g_out")]),
                ):
                    p = _run_py(sc, bad_in_args)
                    self.assertEqual(p.returncode, 2, f"Expected rc=2 for bad input {sc.name} {bad_in_args}: {p.stderr}")
                    self.assertNotIn("Traceback", p.stderr)
                    neg_count += 1

                # 4. Pure-ASCII & leading/trailing whitespace rejection across ALL 4 scripts (10 cases)
                non_ascii_p = str(tdir / ("caf" + "\u00e9.json"))
                lead_ws_p = " " + str(tdir / "ws_lead.json")
                trail_ws_p = str(tdir / "ws_trail.json") + " "
                for sc, ws_args in (
                    (verifier, ["--out-json", non_ascii_p]),
                    (verifier, ["--out-json", lead_ws_p]),
                    (verifier, ["--stage-dir", " " + str(STAGE_ROOT)]),
                    (builder, ["--verify-only", "--out-json", non_ascii_p]),
                    (builder, ["--verify-only", "--out-json", trail_ws_p]),
                    (gen, ["--out-dir", str(tdir / "ok_dir"), "--out-json", non_ascii_p]),
                    (gen, ["--out-dir", " " + str(tdir / "ok_dir")]),
                    (e2e, ["--out-json", non_ascii_p]),
                    (e2e, ["--out-json", trail_ws_p]),
                    (e2e, ["--docs-dir", str(STAGE_ROOT / "docs") + " "]),
                ):
                    p = _run_py(sc, ws_args)
                    self.assertEqual(p.returncode, 2, f"Expected rc=2 for ascii/ws {sc.name} {ws_args}: {p.stderr}")
                    self.assertNotIn("Traceback", p.stderr)
                    neg_count += 1

                # 5. Read-only parent (chmod 555) fail-fast across verifier & generator (2 cases)
                for sc, ro_args in (
                    (verifier, ["--out-json", str(ro_parent / "v.json")]),
                    (gen, ["--out-dir", str(ro_parent / "sub_out")]),
                ):
                    p = _run_py(sc, ro_args)
                    self.assertEqual(p.returncode, 2, f"Expected rc=2 for chmod 555 parent {sc.name}: {p.stderr}")
                    self.assertNotIn("Traceback", p.stderr)
                    neg_count += 1

                # 6. Sensitive output token rejection (7 cases)
                for tok in FORBIDDEN_OUT_TOKENS:
                    p = _run_py(verifier, ["--out-json", str(tdir / f"audit_{tok}_dump.json")])
                    self.assertEqual(p.returncode, 2, f"Expected rc=2 for sensitive token {tok}")
                    self.assertNotIn("Traceback", p.stderr)
                    neg_count += 1

                # 7. All 13/13 Forbidden Paid-GPU Env Keys across scripts (16 cases)
                self.assertEqual(len(FORBIDDEN_PAID_GPU_ENV_KEYS), 13)
                for k in FORBIDDEN_PAID_GPU_ENV_KEYS:
                    p = _run_py(verifier, ["--skip-sha256sums"], env_extra={k: "blocked-test-val"})
                    self.assertEqual(p.returncode, 2, f"Expected rc=2 for paid-GPU env {k} on verifier")
                    neg_count += 1
                vast_k = "VAST_API_" + "KEY"
                for sc, base_args in (
                    (builder, ["--verify-only"]),
                    (gen, ["--out-dir", str(tdir / "out_g")]),
                    (e2e, []),
                ):
                    p = _run_py(sc, base_args, env_extra={vast_k: "blocked-test-val"})
                    self.assertEqual(p.returncode, 2, f"Expected rc=2 for paid-GPU env on {sc.name}")
                    neg_count += 1

                # 8. Day-1 TMPDIR/TEMP/TMP adversarial firewall across ALL 4 scripts (36 cases)
                bad_tmps = (
                    "/etc",
                    "//root",
                    "///run",
                    str(sym_dir),
                    str(ro_parent),
                    str(victim),
                    str(tdir / "does_not_exist_vs39"),
                    " /tmp",
                    str(tdir / ("caf" + "\u00e9_tmp")),
                )
                for bad_t in bad_tmps:
                    for ek in ("TMPDIR", "TEMP", "TMP"):
                        p = _run_py(verifier, ["--skip-sha256sums"], env_extra={ek: bad_t})
                        self.assertEqual(p.returncode, 2, f"Expected rc=2 for {ek}={bad_t!r} on verifier")
                        self.assertNotIn("Traceback", p.stderr)
                        neg_count += 1
                for sc, base_args in (
                    (builder, ["--verify-only"]),
                    (gen, ["--out-dir", str(tdir / "out_g")]),
                    (e2e, []),
                ):
                    for ek in ("TMPDIR", "TEMP", "TMP"):
                        p = _run_py(sc, base_args, env_extra={ek: "//root"})
                        self.assertEqual(p.returncode, 2, f"Expected rc=2 for {ek}=//root on {sc.name}")
                        self.assertNotIn("Traceback", p.stderr)
                        neg_count += 1

                self.assertGreaterEqual(neg_count, 100)
                self.assertEqual(victim.read_text(encoding="ascii"), "DO_NOT_OVERWRITE_V39\n")
            finally:
                os.chmod(ro_parent, 0o755)

    def test_08_safe_external_out_json_succeeds_on_verifier_and_builder(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs39_safe_") as td:
            v_out = Path(td) / "verify_receipt.json"
            b_out = Path(td) / "builder_receipt.json"

            p1 = _run_py(SCRIPTS_DIR / "verify_v39_pages_and_deck.py", ["--out-json", str(v_out)])
            self.assertEqual(p1.returncode, 0, p1.stderr)
            d1 = json.loads(v_out.read_text(encoding="ascii"))
            self.assertTrue(d1["ok"])
            self.assertEqual(d1["status"], "VERISUBNET_V39_PAGES_AND_DECK_VERIFIED")

            p2 = _run_py(SCRIPTS_DIR / "build_v39_pages_data.py", ["--verify-only", "--out-json", str(b_out)])
            self.assertEqual(p2.returncode, 0, p2.stderr)
            d2 = json.loads(b_out.read_text(encoding="ascii"))
            self.assertTrue(d2["ok"])
            self.assertEqual(d2["v39_total_attacks_blocked"], 320)
            self.assertEqual(d2["v39_total_unguarded_rao"], 125195700588169)
            self.assertEqual(d2["v39_mev_shield_unguarded_rao"], 23385515128421)
            self.assertEqual(d2["v39_clmm_unguarded_rao"], 27763581440296)
            self.assertEqual(d2["v39_associate_evm_unguarded_rao"], 27796035642610)
            self.assertEqual(d2["v39_autostake_unguarded_rao"], 24886516835825)
            self.assertEqual(d2["v39_ratelimit_unguarded_rao"], 21364051541017)
            self.assertEqual(d2["v39_secp256k1_high_s_blocked"], 64)
            self.assertTrue(d2["v39_sn61_clean"])
            self.assertEqual(d2["sarif_rules"], 67)
            self.assertEqual(d2["sarif_findings"], 305)


if __name__ == "__main__":
    unittest.main()
