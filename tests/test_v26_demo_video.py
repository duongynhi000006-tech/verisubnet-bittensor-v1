#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.6 -- Offline Self-Contained Verification Suite for 150s HackQuest Live Product Demo Video Pack.

100% Pure Python 3.10+ stdlib (zero third-party PyPI deps, zero assert, zero bare except).
"""

import sys

sys.dont_write_bytecode = True

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
STAGE_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from build_v26_demo_video import FORBIDDEN_OUT_TOKENS
from verify_v26_demo_video import (
    EXPECTED_STAGE_FILES,
    MAX_MP4_BYTES,
    parse_png_dims,
    verify_stage,
)


class TestVeriSubnetV26DemoVideo150s(unittest.TestCase):
    def test_01_full_verifier_passes_with_sums_and_zero_jargon(self) -> None:
        ok, report = verify_stage(STAGE_ROOT, check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        self.assertEqual(report["status"], "VERISUBNET_V26_DEMO_VIDEO_VERIFIED")
        self.assertEqual(report["sha256sums_verified_count"], 15)
        self.assertEqual(report["public_jargon_hits"], 0)
        self.assertEqual(report["png_count_1920x1080"], 7)

    def test_02_mp4_stream_faststart_150s_duration_and_15mib_cap(self) -> None:
        ok, report = verify_stage(STAGE_ROOT, check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        mp4 = report["mp4"]
        self.assertGreater(mp4["bytes"], 500_000)
        self.assertLessEqual(mp4["bytes"], MAX_MP4_BYTES)
        self.assertTrue(mp4["moov_early_faststart"])
        self.assertGreaterEqual(mp4["duration_sec"], 149.2)
        self.assertLessEqual(mp4["duration_sec"], 150.8)
        self.assertEqual(mp4["video"]["codec"], "h264")
        self.assertEqual((mp4["video"]["width"], mp4["video"]["height"]), (1920, 1080))
        self.assertEqual(mp4["video"]["pix_fmt"], "yuv420p")
        self.assertEqual(mp4["video"]["r_frame_rate"], "30/1")
        self.assertGreaterEqual(mp4["video"]["duration_sec"], 149.2)
        self.assertGreaterEqual(mp4["video"]["nb_frames"], 4485)
        self.assertEqual(mp4["audio"]["codec"], "aac")
        self.assertEqual(mp4["audio"]["sample_rate"], 48000)
        self.assertEqual(mp4["audio"]["channels"], 2)
        self.assertGreaterEqual(mp4["audio"]["duration_sec"], 149.2)

    def test_03_audio_loudness_minus18db_band_zero_clipping_and_zero_dead_silence(self) -> None:
        ok, report = verify_stage(STAGE_ROOT, check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        aq = report["mp4"]["audio_quality"]
        self.assertGreaterEqual(aq["mean_volume_db"], -19.0)
        self.assertLessEqual(aq["mean_volume_db"], -17.0)
        self.assertLessEqual(aq["max_volume_db"], -0.1)
        self.assertEqual(aq["dead_silence_segments_ge_2s"], 0)

    def test_04_srt_16_monotonic_cues_and_7_pngs_1920x1080(self) -> None:
        ok, report = verify_stage(STAGE_ROOT, check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        self.assertEqual(report["srt"]["cue_count"], 16)
        self.assertGreaterEqual(report["srt"]["last_end_ms"], 146_000)
        for rel in EXPECTED_STAGE_FILES:
            if rel.endswith(".png"):
                self.assertEqual(parse_png_dims(STAGE_ROOT / rel), (1920, 1080), msg=rel)

    def test_05_zero_collision_overlay_no_github_and_pure_ascii_lf(self) -> None:
        for forbidden in ("README.md", "docs", "deck", ".github", "tools", "benchmarks", "action.yml"):
            self.assertFalse((STAGE_ROOT / forbidden).exists(), msg=f"Forbidden path exists: {forbidden}")
        for rel in EXPECTED_STAGE_FILES:
            if rel.endswith((".png", ".mp4")):
                continue
            raw = (STAGE_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, msg=f"CR byte in {rel}")
            self.assertNotIn(b"\x00", raw, msg=f"NUL byte in {rel}")
            raw.decode("ascii")

    def test_06_negative_output_guards_verifier_and_builder_fail_fast(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v26_demo_video.py")
        builder = str(SCRIPTS_DIR / "build_v26_demo_video.py")
        with tempfile.TemporaryDirectory(prefix="vs26v_neg_") as tmpdir:
            td = Path(tmpdir)
            for tok in FORBIDDEN_OUT_TOKENS:
                r1 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"out_{tok}.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r1.returncode, 2, msg=f"Verifier leaf token '{tok}' not rejected")
                r2 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"dir_{tok}" / "clean.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=f"Verifier parent token '{tok}' not rejected")

            for bad_out in (str(td / "a" / ".." / "b.json"), str(STAGE_ROOT / "forbidden.json")):
                rb = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", bad_out],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(rb.returncode, 2, msg=f"Unsafe path not rejected: {bad_out}")

            sym_target = td / "real.json"
            sym_link = td / "link.json"
            os.symlink(str(sym_target), str(sym_link))
            rs = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(sym_link)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rs.returncode, 2, msg="Symlink output path not rejected")

            r_bld = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    builder,
                    "--v26-stage",
                    str(STAGE_ROOT),
                    "--v26-pages-stage",
                    str(STAGE_ROOT),
                    "--out-dir",
                    str(STAGE_ROOT),
                    "--piper-model",
                    str(STAGE_ROOT / "LICENSE"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_bld.returncode, 2, msg="Builder in-stage write without --allow-stage-write not rejected")

    def test_07_cli_verifier_writes_safe_external_receipt(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v26_demo_video.py")
        with tempfile.TemporaryDirectory(prefix="vs26v_ok_") as tmpdir:
            safe_out = Path(tmpdir) / "clean_v26_video_receipt.json"
            r = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(safe_out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, msg=r.stderr)
            payload = json.loads(safe_out.read_text(encoding="ascii"))
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["status"], "VERISUBNET_V26_DEMO_VIDEO_VERIFIED")


if __name__ == "__main__":
    unittest.main()
