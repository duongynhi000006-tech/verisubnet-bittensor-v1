#!/usr/bin/env python3
"""Clean-room unit & adversarial firewall tests for VeriSubnet V3.0.0 Pages & Deck."""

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

from build_v30_pages_data import (  # noqa: E402
    FORBIDDEN_OUT_TOKENS,
    FORBIDDEN_PAID_GPU_ENV_KEYS,
    PINNED_UPSTREAM_SHAS,
    verify_bundle,
)
from generate_v30_deck_and_figures import (  # noqa: E402
    build_deck_html,
    build_fig1_svg,
    build_fig2_svg,
    scan_public_jargon,
)
from verify_v30_pages_and_deck import (  # noqa: E402
    audit_strict_csp_html_js,
    verify_stage,
)


def _run_py(script: Path, args: List[str], env_extra: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess[str]:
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


class TestVeriSubnetV30PagesAndDeck(unittest.TestCase):
    def test_01_live_stage_verification_passes(self) -> None:
        res = verify_stage(STAGE_ROOT, skip_sha256sums=False)
        self.assertTrue(res["ok"], f"Live stage audit failed: {res['errors']}")
        self.assertEqual(res["status"], "VERISUBNET_V30_PAGES_AND_DECK_VERIFIED")
        self.assertTrue(res["zero_core_collisions"])
        self.assertEqual(res["verbatim_assets_verified"], 7)
        self.assertEqual(res["fig1"]["width"], 3600)
        self.assertEqual(res["fig1"]["height"], 2100)
        self.assertEqual(res["fig1"]["phys"], [11811, 11811, 1])
        self.assertEqual(res["fig2"]["width"], 3600)
        self.assertEqual(res["fig2"]["height"], 2100)
        self.assertEqual(res["fig2"]["phys"], [11811, 11811, 1])
        self.assertEqual(res["deck_pdf"]["pages"], 10)
        self.assertTrue(res["deck_pdf"]["page_size_1440x810_ok"])
        self.assertEqual(res["deck_pdf"]["raw_image_xobjects"], 0)
        self.assertEqual(res["deck_pdf"]["pdfimages_count"], 0)
        self.assertEqual(res["deck_pdf"]["missing_uris"], [])
        self.assertTrue(res["deck_pdf"]["text_checks_ok"])

    def test_02_exact_integer_rao_and_v30_4suite_metrics_recomputation(self) -> None:
        data_p = STAGE_ROOT / "docs" / "data" / "v30_portal_data.json"
        bundle = json.loads(data_p.read_text(encoding="ascii"))
        summary = verify_bundle(bundle)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["v30_slippage_unguarded_rao"], 6927180673423)
        self.assertEqual(summary["v30_slippage_guarded_rao"], 0)
        self.assertEqual(summary["v30_k_monotonic_swaps"], 1024)
        self.assertEqual(summary["v30_gov_blocked"], 64)
        self.assertEqual(summary["v30_epistula_blocked"], 48)
        self.assertEqual(summary["v30_delegate_blocked"], 32)
        self.assertEqual(summary["finney_128_n50_eq_1"], 83)
        self.assertEqual(summary["sarif_rules"], 22)
        self.assertEqual(summary["sarif_findings"], 82)
        self.assertEqual(summary["autofix_findings_before_after"], [4, 0])
        self.assertEqual(summary["benchmark_classification"], "LOCAL_SIMULATION_BENCHMARK")

        # Tamper 1 rao in SN1 and verify recomputation fails closed
        bad = copy.deepcopy(bundle)
        bad["v30_dtao_slippage_sandwich"]["per_subnet"][0]["unguarded_sandwich_loss_rao"] = str(
            int(bad["v30_dtao_slippage_sandwich"]["per_subnet"][0]["unguarded_sandwich_loss_rao"]) + 1
        )
        with self.assertRaises(ValueError):
            verify_bundle(bad)

        # Tamper disclosure flag and verify fail-closed
        bad2 = copy.deepcopy(bundle)
        bad2["honest_scope_disclosure"]["live_mainnet_tao_claimed"] = True
        with self.assertRaises(ValueError):
            verify_bundle(bad2)

    def test_03_canary_mutation_proves_zero_hardcoded_metrics_in_figures_and_deck(self) -> None:
        data_p = STAGE_ROOT / "docs" / "data" / "v30_portal_data.json"
        bundle = json.loads(data_p.read_text(encoding="ascii"))
        mut = copy.deepcopy(bundle)
        mut["v30_dtao_slippage_sandwich"]["unguarded_total_extracted_rao"] = "88888888000000"
        mut["v30_dtao_slippage_sandwich"]["per_subnet"][0]["probe_500tao_equiv_impact_bps"] = 1899
        mut["v30_governance_rugpull"]["attacks_blocked"] = 63
        mut["v30_axon_epistula"]["attacks_blocked"] = 47
        mut["v30_delegate_census"]["finney_128_census"]["nakamoto_50_eq_1_count"] = 91
        mut["sarif"]["total_findings"] = 95
        mut["v30_subnet_autofix"]["vulnerable_fixture_findings_before"] = 7

        f1 = build_fig1_svg(mut)
        f2 = build_fig2_svg(mut)
        dk = build_deck_html(mut, f1, f2)

        self.assertIn("88,888.89", f1)
        self.assertIn("1,899 bps", f1)
        self.assertIn("91/128", f1)
        self.assertIn("63/64", f2)
        self.assertIn("47/48", f2)
        self.assertIn("95 Findings", f2)
        self.assertIn("7 -&gt; 0", f2)
        self.assertIn("88,888.89", dk)
        self.assertIn("91/128", dk)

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
        ]
        for h_bad, j_bad in bad_cases:
            errs = audit_strict_csp_html_js(h_bad, j_bad)
            self.assertGreater(len(errs), 0, "Expected Strict-CSP violation to be rejected.")

    def test_05_zero_core_collision_and_readme_parity_drift_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs30_coll_") as td:
            dst = Path(td) / "stage"
            shutil.copytree(STAGE_ROOT, dst)
            # Case A: Introduce forbidden core file README_V30_... or action.yml
            for coll_name in ("README.md", "action.yml"):
                (dst / coll_name).write_text("# forbidden core collision\n", encoding="ascii")
                res_a = verify_stage(dst, skip_sha256sums=True)
                self.assertFalse(res_a["ok"])
                self.assertFalse(res_a["zero_core_collisions"])
                (dst / coll_name).unlink()

            # Case B: Drift README_V30_PAGES_AND_DECK.md SHA
            rm = dst / "README_V30_PAGES_AND_DECK.md"
            rm.write_text(
                rm.read_text(encoding="ascii").replace(
                    PINNED_UPSTREAM_SHAS["v30_subnet_autofix_patch_sha256"],
                    "0" * 64,
                ),
                encoding="ascii",
            )
            res_b = verify_stage(dst, skip_sha256sums=True)
            self.assertFalse(res_b["ok"])
            self.assertTrue(any("patch_sha" in e for e in res_b["errors"]))

    def test_06_public_jargon_and_pending_token_leak_detector(self) -> None:
        samples = [
            "internal note " + "#" + "9693",
            "assigned to " + "t4" + "-design-ops",
            "host path /opt/" + "bounty" + "_vps/work/",
            "hash is " + "PENDING" + "_RENDER",
        ]
        for s in samples:
            hits = scan_public_jargon({"probe": s})
            self.assertGreater(len(hits), 0, f"Expected jargon detector to catch: {s}")

    def test_07_adversarial_cli_firewall_symlinks_protected_prefixes_inc01_and_paid_gpu(self) -> None:
        builder = SCRIPTS_DIR / "build_v30_pages_data.py"
        gen = SCRIPTS_DIR / "generate_v30_deck_and_figures.py"
        e2e = SCRIPTS_DIR / "playwright_e2e_v30_pages.py"
        verifier = SCRIPTS_DIR / "verify_v30_pages_and_deck.py"

        with tempfile.TemporaryDirectory(prefix="vs30_adv_") as td:
            tdir = Path(td)
            victim = tdir / "victim.txt"
            victim.write_text("DO_NOT_OVERWRITE_V30\n", encoding="ascii")
            sym_file = tdir / "sym_out.json"
            os.symlink(victim, sym_file)
            sym_dir = tdir / "sym_dir"
            os.symlink(tdir, sym_dir)

            neg_count = 0

            # 1. Symlink target & symlink ancestor across scripts (8 cases)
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
                neg_count += 1

            # 3. Lexical PROTECTED_SYS_PREFIXES including /root & /run pre-lstat across both out-json and stage-dir (9 cases)
            for bad_sys in ("/etc/vs30.json", "/opt/vs30.json", "/root/vs30.json", "/run/vs30.json", "/proc/vs30.json", "/usr/vs30.json", "/var/vs30.json"):
                p = _run_py(verifier, ["--out-json", bad_sys])
                self.assertEqual(p.returncode, 2, f"Expected rc=2 for protected prefix {bad_sys}")
                neg_count += 1
            for sc, bad_dir_arg in ((verifier, ["--stage-dir", "/root/unreadable_dir"]), (e2e, ["--docs-dir", "/root/unreadable_dir"])):
                p = _run_py(sc, bad_dir_arg)
                self.assertEqual(p.returncode, 2, f"Expected rc=2 for /root input dir on {sc.name}")
                neg_count += 1

            # 4. Sensitive output token rejection (7 cases)
            for tok in FORBIDDEN_OUT_TOKENS:
                p = _run_py(verifier, ["--out-json", str(tdir / f"audit_{tok}_dump.json")])
                self.assertEqual(p.returncode, 2, f"Expected rc=2 for sensitive token {tok}")
                neg_count += 1

            # 5. All 6/6 Forbidden Paid-GPU Env Keys across scripts (9 cases)
            for k in FORBIDDEN_PAID_GPU_ENV_KEYS:
                p = _run_py(verifier, ["--skip-sha256sums"], env_extra={k: "blocked-test-val"})
                self.assertEqual(p.returncode, 2, f"Expected rc=2 for paid-GPU env {k} on verifier")
                neg_count += 1
            for sc, base_args in (
                (builder, ["--verify-only"]),
                (gen, ["--out-dir", str(tdir / "out_g")]),
                (e2e, []),
            ):
                p = _run_py(sc, base_args, env_extra={"VAST_API_KEY": "blocked-test-val"})
                self.assertEqual(p.returncode, 2, f"Expected rc=2 for VAST_API_KEY on {sc.name}")
                neg_count += 1

            self.assertGreaterEqual(neg_count, 38)
            self.assertEqual(victim.read_text(encoding="ascii"), "DO_NOT_OVERWRITE_V30\n")

    def test_08_safe_external_out_json_succeeds_on_verifier_and_builder(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs30_safe_") as td:
            v_out = Path(td) / "verify_receipt.json"
            b_out = Path(td) / "builder_receipt.json"

            p1 = _run_py(SCRIPTS_DIR / "verify_v30_pages_and_deck.py", ["--out-json", str(v_out)])
            self.assertEqual(p1.returncode, 0, p1.stderr)
            d1 = json.loads(v_out.read_text(encoding="ascii"))
            self.assertTrue(d1["ok"])
            self.assertEqual(d1["status"], "VERISUBNET_V30_PAGES_AND_DECK_VERIFIED")

            p2 = _run_py(SCRIPTS_DIR / "build_v30_pages_data.py", ["--verify-only", "--out-json", str(b_out)])
            self.assertEqual(p2.returncode, 0, p2.stderr)
            d2 = json.loads(b_out.read_text(encoding="ascii"))
            self.assertTrue(d2["ok"])
            self.assertEqual(d2["v30_slippage_unguarded_rao"], 6927180673423)


if __name__ == "__main__":
    unittest.main()
