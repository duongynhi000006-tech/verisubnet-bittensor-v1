#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.8.0 -- Clean-Room Unit Test Suite for 60-Second HackQuest 2026
Bittensor Global Hackathon Showcase Video Stage (60+ Rules Milestone).

100% Pure Python 3.10+ stdlib (zero writes to stage tree, zero bare except, zero assert,
includes Day-1 TMPDIR/TEMP/TMP env adversarial negative coverage).
"""

import sys

sys.dont_write_bytecode = True

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
STAGE_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_verisubnet_v38_60s_video as bmod
import verify_verisubnet_v38_60s_video as vmod


class TestVeriSubnetV3860sShowcaseVideo(unittest.TestCase):
    def test_01_full_verifier_passes_with_sums_and_zero_jargon(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok, f"Verifier failed: {rep.get('errors')}")
        self.assertEqual(rep["status"], "VERISUBNET_V38_60S_SHOWCASE_VIDEO_VERIFIED")
        self.assertEqual(rep["stage_files_expected"], 17)
        self.assertEqual(rep["sha256sums_verified_count"], 17)
        self.assertEqual(rep["png_count_1920x1080"], 9)
        self.assertEqual(rep["public_jargon_hits"], 0)
        self.assertEqual(rep["errors"], [])

    def test_02_mp4_stream_faststart_exact_1800_frames_60s_and_5mib_cap(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        mp4 = rep["mp4"]
        self.assertTrue(mp4["moov_early_faststart"])
        self.assertLessEqual(mp4["bytes"], vmod.MAX_MP4_BYTES)
        self.assertLessEqual(mp4["duration_sec"], 60.05)
        self.assertAlmostEqual(mp4["duration_sec"], 60.0, delta=0.15)
        self.assertEqual(mp4["video"]["codec"], "h264")
        self.assertEqual(mp4["video"]["pix_fmt"], "yuv420p")
        self.assertEqual(mp4["video"]["width"], 1920)
        self.assertEqual(mp4["video"]["height"], 1080)
        self.assertEqual(mp4["video"]["r_frame_rate"], "30/1")
        self.assertEqual(mp4["video"]["nb_frames"], 1800)
        self.assertAlmostEqual(mp4["video"]["duration_sec"], 60.0, delta=0.15)
        self.assertEqual(mp4["audio"]["codec"], "aac")
        self.assertEqual(mp4["audio"]["sample_rate"], 48000)
        self.assertEqual(mp4["audio"]["channels"], 2)
        self.assertAlmostEqual(mp4["audio"]["duration_sec"], 60.0, delta=0.15)

    def test_03_audio_loudness_zero_clipping_zero_silence_zero_black(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        aq = rep["mp4"]["audio_quality"]
        self.assertGreaterEqual(aq["mean_volume_db"], -18.0)
        self.assertLessEqual(aq["mean_volume_db"], -16.0)
        self.assertLessEqual(aq["max_volume_db"], -1.0)
        self.assertEqual(aq["dead_silence_segments_ge_2s"], 0)
        self.assertEqual(aq["black_segments_ge_0p5s"], 0)

    def test_04_srt_8_monotonic_cues_and_9_pngs_1920x1080(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        self.assertEqual(rep["srt"]["cue_count"], 8)
        self.assertLessEqual(rep["srt"]["first_start_ms"], 1000)
        self.assertGreaterEqual(rep["srt"]["last_end_ms"], 59000)
        self.assertLessEqual(rep["srt"]["last_end_ms"], 60100)
        self.assertGreaterEqual(rep["srt"]["min_cue_ms"], 4000)
        self.assertLessEqual(rep["srt"]["max_cue_ms"], 12000)
        self.assertEqual(len(rep["srt"]["cue_durations_ms"]), 8)
        self.assertEqual(rep["png_count_1920x1080"], 9)

        # Fail-closed check: truncated Beat 08 (< 4000 ms) or oversized (> 12000 ms) cue MUST be rejected
        with tempfile.TemporaryDirectory(prefix="vs38w_srt_") as td:
            bad_short = Path(td) / "short.srt"
            bad_short.write_text(
                "1\n00:00:00,000 --> 00:00:08,500\nBeat 1\n\n"
                "2\n00:00:08,500 --> 00:00:17,000\nBeat 2\n\n"
                "3\n00:00:17,000 --> 00:00:25,500\nBeat 3\n\n"
                "4\n00:00:25,500 --> 00:00:34,000\nBeat 4\n\n"
                "5\n00:00:34,000 --> 00:00:42,500\nBeat 5\n\n"
                "6\n00:00:42,500 --> 00:00:51,000\nBeat 6\n\n"
                "7\n00:00:51,000 --> 00:00:58,133\nBeat 7\n\n"
                "8\n00:00:58,133 --> 00:01:00,000\nBeat 8\n",
                encoding="ascii",
                newline="\n",
            )
            short_errs: list[str] = []
            vmod.audit_srt(bad_short, short_errs)
            self.assertTrue(
                any("duration outside [4000, 12000] ms" in e for e in short_errs),
                f"Expected short-cue rejection, got {short_errs}",
            )

            bad_long = Path(td) / "long.srt"
            bad_long.write_text(
                "1\n00:00:00,000 --> 00:00:15,000\nBeat 1\n\n"
                "2\n00:00:15,000 --> 00:00:21,000\nBeat 2\n\n"
                "3\n00:00:21,000 --> 00:00:27,000\nBeat 3\n\n"
                "4\n00:00:27,000 --> 00:00:33,000\nBeat 4\n\n"
                "5\n00:00:33,000 --> 00:00:39,000\nBeat 5\n\n"
                "6\n00:00:39,000 --> 00:00:46,000\nBeat 6\n\n"
                "7\n00:00:46,000 --> 00:00:53,000\nBeat 7\n\n"
                "8\n00:00:53,000 --> 00:01:00,000\nBeat 8\n",
                encoding="ascii",
                newline="\n",
            )
            long_errs: list[str] = []
            vmod.audit_srt(bad_long, long_errs)
            self.assertTrue(
                any("duration outside [4000, 12000] ms" in e for e in long_errs),
                f"Expected long-cue rejection, got {long_errs}",
            )

        # Verify builder enforces fail-closed zero-truncation audio gate (no silent PCM chop)
        builder_src = (STAGE_ROOT / "scripts" / "build_verisubnet_v38_60s_video.py").read_text(encoding="ascii")
        self.assertIn("speech_samples > target_samples", builder_src)
        self.assertNotIn("speech_pcm[: target_samples * 2]", builder_src)

    def test_05_zero_collision_overlay_no_github_and_pure_ascii_lf(self) -> None:
        for forbidden in vmod.FORBIDDEN_OVERLAY_PATHS:
            self.assertFalse((STAGE_ROOT / forbidden).exists(), f"Forbidden collision: {forbidden}")
        for rel in vmod.EXPECTED_STAGE_FILES + ["SHA256SUMS.txt"]:
            if rel.endswith(".png") or rel.endswith(".mp4"):
                continue
            raw = (STAGE_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {rel}")
            self.assertNotIn(b"\x00", raw, f"NUL found in {rel}")
            raw.decode("ascii")

    def test_06_honest_simulation_scope_1to1_live_anchors_and_v38_metrics(self) -> None:
        for rel in ("README_V38_60S_SHOWCASE_VIDEO.md", bmod.SCRIPT_MD_REL):
            txt = (STAGE_ROOT / rel).read_text(encoding="ascii")
            self.assertIn("LOCAL_SIMULATION_BENCHMARK", txt)
            self.assertIn("claimed_zero_days = 0", txt)
            self.assertIn("live_mainnet_tao_claimed = false", txt)
            self.assertIn("testnet_deployed = false", txt)
            self.assertIn("onchain_extrinsics_broadcast = false", txt)
            self.assertIn("fabricated_tx_hashes = 0", txt)
            self.assertIn(bmod.LIVE_CORE_COMMIT_SHORT, txt)
            self.assertIn(bmod.LIVE_PAGES_COMMIT_SHORT, txt)
            self.assertIn(bmod.LIVE_HACKQUEST_VIDEO_URL, txt)
            self.assertIn(bmod.PINNED_FINNEY_SNAPSHOT_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_CORE_SHA256SUMS_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_REPORT_JSON_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_CORE_DIGEST_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_SARIF_JSON_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_PATCH_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_ACTION_YML_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_LIVE_PAGES_SUMS_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_LIVE_PORTAL_DATA_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_LIVE_DECK_PDF_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_LIVE_FIG1_PNG_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V38_LIVE_FIG2_PNG_SHA256[:8], txt)
            self.assertIn("112,840.394082676", txt)
            self.assertIn("194/194", txt)
            self.assertIn("5 -> 0", txt)
            self.assertIn("TMPDIR", txt)
            self.assertIn("staged", txt)
            self.assertNotIn("PEND" + "ING_VS38_60S_", txt)

    def test_07_adversarial_negative_guards_ascii_strip_slashes_ro_parent_symlinks_tmpdir_and_paid_gpu_envs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs38w_neg_") as td:
            td_p = Path(td)
            victim = td_p / "victim.json"
            victim.write_text("VICTIM_INTACT\n", encoding="ascii")

            sym = td_p / "sym_out.json"
            os.symlink(str(victim), str(sym))

            sym_dir = td_p / "sym_dir"
            real_sub = td_p / "real_sub"
            real_sub.mkdir()
            os.symlink(str(real_sub), str(sym_dir))

            ro_parent = td_p / "ro_parent"
            ro_parent.mkdir()
            os.chmod(ro_parent, 0o555)
            checked = 0
            try:
                bad_paths = [
                    *[str(td_p / f"out_{tok}.json") for tok in bmod.FORBIDDEN_OUT_TOKENS],
                    str(td_p / ".." / "escape.json"),
                    "/tmp/../etc/shadow_test.json",
                    "/root/forbidden_out.json",
                    "//root/forbidden_out.json",
                    "///root/.ssh/forbidden_out.json",
                    "/run/forbidden_out.json",
                    "///run/forbidden_out.json",
                    "/etc/forbidden_out.json",
                    "/opt/forbidden_out.json",
                    str(sym),
                    str(sym_dir / "nested.json"),
                    str(STAGE_ROOT / "in_stage.json"),
                    str(td_p),
                    str(ro_parent / "new_sub" / "clean.json"),
                    str(td_p / ("caf" + chr(0xE9) + ".json")),
                    " " + str(td_p / "lead_space.json"),
                    str(td_p / "trail_space.json") + " ",
                ]
                for bad_arg in bad_paths:
                    r = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "verify_verisubnet_v38_60s_video.py"),
                            "--out-json",
                            bad_arg,
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(r.returncode, 2, f"Expected rc=2 for {bad_arg!r}, got {r.returncode}")
                    self.assertNotIn("Traceback", r.stderr)
                    checked += 1

                for bad_stage in (
                    "/root",
                    "//root",
                    "///run",
                    " " + str(STAGE_ROOT),
                    str(STAGE_ROOT) + " ",
                    str(td_p / ("caf" + chr(0xE9))),
                ):
                    rs = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "verify_verisubnet_v38_60s_video.py"),
                            "--stage-root",
                            bad_stage,
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rs.returncode, 2, f"Expected rc=2 for --stage-root {bad_stage!r}")
                    self.assertNotIn("Traceback", rs.stderr)
                    checked += 1

                self.assertEqual(victim.read_text(encoding="ascii"), "VICTIM_INTACT\n")

                rb_ro = subprocess.run(
                    [
                        sys.executable,
                        "-O",
                        "-B",
                        "-W",
                        "error",
                        str(SCRIPTS_DIR / "build_verisubnet_v38_60s_video.py"),
                        "--v38-core-stage",
                        str(STAGE_ROOT),
                        "--v38-live-pages-stage",
                        str(STAGE_ROOT),
                        "--out-dir",
                        str(ro_parent / "new_sub_out"),
                        "--piper-model",
                        str(td_p / "missing.onnx"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(rb_ro.returncode, 2, f"Expected rc=2 for unwritable out-dir, got {rb_ro.returncode}")
                checked += 1

                for bad_out_dir in (
                    *[str(td_p / f"dir_{tok}") for tok in bmod.FORBIDDEN_OUT_TOKENS],
                    str(td_p / ("caf" + chr(0xE9) + "_out")),
                    " " + str(td_p / "sp_out"),
                ):
                    rb_od = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "build_verisubnet_v38_60s_video.py"),
                            "--v38-core-stage",
                            str(STAGE_ROOT),
                            "--v38-live-pages-stage",
                            str(STAGE_ROOT),
                            "--out-dir",
                            bad_out_dir,
                            "--piper-model",
                            str(td_p / "missing.onnx"),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rb_od.returncode, 2, f"Expected rc=2 for builder out-dir {bad_out_dir!r}")
                    self.assertNotIn("Traceback", rb_od.stderr)
                    checked += 1

                for env_k in bmod.FORBIDDEN_PAID_GPU_ENV_KEYS:
                    env_bad = dict(os.environ)
                    env_bad[env_k] = "1"
                    rv = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "verify_verisubnet_v38_60s_video.py"),
                        ],
                        env=env_bad,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rv.returncode, 2, f"Expected rc=2 for verifier paid-GPU env {env_k}")
                    checked += 1

                    rb_env = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "build_verisubnet_v38_60s_video.py"),
                            "--v38-core-stage",
                            str(STAGE_ROOT),
                            "--v38-live-pages-stage",
                            str(STAGE_ROOT),
                            "--out-dir",
                            str(td_p / "out_dir"),
                            "--piper-model",
                            str(td_p / "missing.onnx"),
                        ],
                        env=env_bad,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rb_env.returncode, 2, f"Expected rc=2 for builder paid-GPU env {env_k}")
                    checked += 1

                bad_tmp_vals = (
                    "/root",
                    "//root",
                    "///run",
                    str(td_p / ".." / "escape_tmp"),
                    str(sym_dir),
                    str(ro_parent),
                    str(victim),
                    " " + str(td_p),
                    str(td_p / ("caf" + chr(0xE9) + "_tmp")),
                    str(td_p / "missing_tmp_dir"),
                )
                for tk_idx, bad_tmp in enumerate(bad_tmp_vals):
                    tmp_k = bmod.TMP_ENV_KEYS[tk_idx % len(bmod.TMP_ENV_KEYS)]
                    env_tmp = dict(os.environ)
                    env_tmp[tmp_k] = bad_tmp
                    rv_t = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "verify_verisubnet_v38_60s_video.py"),
                        ],
                        env=env_tmp,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rv_t.returncode, 2, f"Expected rc=2 for verifier {tmp_k}={bad_tmp!r}")
                    self.assertNotIn("Traceback", rv_t.stderr)
                    checked += 1

                    rb_t = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "build_verisubnet_v38_60s_video.py"),
                            "--v38-core-stage",
                            str(STAGE_ROOT),
                            "--v38-live-pages-stage",
                            str(STAGE_ROOT),
                            "--out-dir",
                            str(td_p / "out_dir"),
                            "--piper-model",
                            str(td_p / "missing.onnx"),
                        ],
                        env=env_tmp,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rb_t.returncode, 2, f"Expected rc=2 for builder {tmp_k}={bad_tmp!r}")
                    self.assertNotIn("Traceback", rb_t.stderr)
                    checked += 1

                for bad_in in (
                    "/root/nonexistent_dir",
                    "//root/nonexistent_dir",
                    "/run/nonexistent_dir",
                    "///run/nonexistent_dir",
                    " " + str(STAGE_ROOT),
                    str(td_p / ("caf" + chr(0xE9) + "_in")),
                    str(STAGE_ROOT / "forbidden_in_stage"),
                ):
                    rb_bad = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "build_verisubnet_v38_60s_video.py"),
                            "--v38-core-stage",
                            bad_in,
                            "--v38-live-pages-stage",
                            str(STAGE_ROOT),
                            "--out-dir",
                            str(STAGE_ROOT / "forbidden_in_stage"),
                            "--piper-model",
                            str(td_p / "missing.onnx"),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rb_bad.returncode, 2, f"Expected rc=2 for builder bad arg {bad_in!r}")
                    checked += 1

                self.assertGreaterEqual(checked, 95)
            finally:
                os.chmod(ro_parent, 0o755)

    def test_08_cli_verifier_writes_safe_external_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs38w_ok_") as td:
            out_p = Path(td) / "clean.json"
            r = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    "-W",
                    "error",
                    str(SCRIPTS_DIR / "verify_verisubnet_v38_60s_video.py"),
                    "--out-json",
                    str(out_p),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, f"CLI verifier failed: {r.stderr}")
            data = json.loads(out_p.read_text(encoding="ascii"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["status"], "VERISUBNET_V38_60S_SHOWCASE_VIDEO_VERIFIED")
            self.assertEqual(data["sha256sums_verified_count"], 17)

    def test_09_one_byte_mp4_tamper_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vs38w_tamper_") as td:
            copy_root = Path(td) / "stage_copy"
            shutil.copytree(STAGE_ROOT, copy_root)
            mp4_copy = copy_root / bmod.MP4_REL
            raw = bytearray(mp4_copy.read_bytes())
            self.assertGreater(len(raw), 1024)
            raw[-1] ^= 0x01
            mp4_copy.write_bytes(bytes(raw))
            ok, rep = vmod.verify_stage(check_sums=True, stage_root=copy_root)
            self.assertFalse(ok)
            self.assertTrue(any("SHA-256" in e or "SHA256SUMS" in e for e in rep["errors"]))


if __name__ == "__main__":
    unittest.main()
