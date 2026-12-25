#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.5 -- Offline Self-Contained 150s Live Product Demo Video Verification Suite.

100% Pure Python 3.10+ stdlib (zero third-party PyPI dependencies, zero assert, zero bare except).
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

from build_v25_demo_video import FORBIDDEN_OUT_TOKENS
from verify_v25_demo_video import (
    EXPECTED_STAGE_FILES,
    MAX_MP4_BYTES,
    parse_png_dims,
    verify_stage,
)


class TestVeriSubnetV25DemoVideo(unittest.TestCase):
    def test_01_full_verifier_passes_with_sums_and_zero_jargon(self) -> None:
        ok, report = verify_stage(check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        self.assertEqual(report["status"], "VERISUBNET_V25_DEMO_VIDEO_VERIFIED")
        self.assertEqual(report["sha256sums_verified_count"], 15)
        self.assertEqual(report["public_jargon_hits"], 0)
        self.assertEqual(report["png_count_1920x1080"], 7)

    def test_02_mp4_stream_duration_and_size_contract(self) -> None:
        ok, report = verify_stage(check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        mp4 = report["mp4"]
        self.assertGreater(mp4["bytes"], 500_000)
        self.assertLessEqual(mp4["bytes"], MAX_MP4_BYTES)
        self.assertGreaterEqual(mp4["duration_sec"], 149.5)
        self.assertLessEqual(mp4["duration_sec"], 150.5)
        self.assertEqual(mp4["video"]["codec"], "h264")
        self.assertEqual((mp4["video"]["width"], mp4["video"]["height"]), (1920, 1080))
        self.assertEqual(mp4["video"]["pix_fmt"], "yuv420p")
        self.assertEqual(mp4["video"]["r_frame_rate"], "30/1")
        self.assertEqual(mp4["audio"]["codec"], "aac")
        self.assertEqual(mp4["audio"]["sample_rate"], 48000)
        self.assertEqual(mp4["audio"]["channels"], 2)

    def test_03_audio_loudness_zero_clipping_and_zero_dead_silence(self) -> None:
        ok, report = verify_stage(check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        aq = report["mp4"]["audio_quality"]
        self.assertGreaterEqual(aq["mean_volume_db"], -25.0)
        self.assertLessEqual(aq["max_volume_db"], -0.1)
        self.assertEqual(aq["dead_silence_segments_ge_2s"], 0)

    def test_04_srt_16_monotonic_cues_and_7_pngs_1920x1080(self) -> None:
        ok, report = verify_stage(check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        self.assertEqual(report["srt"]["cue_count"], 16)
        self.assertGreaterEqual(report["srt"]["last_end_ms"], 145_000)
        for rel in EXPECTED_STAGE_FILES:
            if rel.endswith(".png"):
                self.assertEqual(parse_png_dims(STAGE_ROOT / rel), (1920, 1080), msg=rel)

    def test_05_zero_collision_overlay_no_github_and_pure_ascii_lf(self) -> None:
        self.assertFalse((STAGE_ROOT / "README.md").exists())
        self.assertFalse((STAGE_ROOT / "docs").exists())
        self.assertFalse((STAGE_ROOT / ".github").exists())
        for rel in EXPECTED_STAGE_FILES:
            if rel.endswith(".png") or rel.endswith(".mp4"):
                continue
            raw = (STAGE_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, msg=f"CR byte in {rel}")
            self.assertNotIn(b"\x00", raw, msg=f"NUL byte in {rel}")
            raw.decode("ascii")

    def test_06_negative_output_guards_verifier_and_builder_fail_fast(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v25_demo_video.py")
        builder = str(SCRIPTS_DIR / "build_v25_demo_video.py")
        with tempfile.TemporaryDirectory(prefix="vs25v_neg_") as tmpdir:
            td = Path(tmpdir)
            for tok in FORBIDDEN_OUT_TOKENS:
                r1 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"out_{tok}.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r1.returncode, 2, msg=f"Verifier token '{tok}' not rejected")

                r2 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"dir_{tok}" / "clean.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=f"Verifier parent dir token '{tok}' not rejected")

            # Traversal '..' & protected stage write on verifier
            for bad_out in (str(td / "a" / ".." / "b.json"), str(STAGE_ROOT / "forbidden.json")):
                r_bad = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", bad_out],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r_bad.returncode, 2)

            # Symlinks (file and parent dir)
            real_f = td / "real.json"
            real_f.write_text("{}", encoding="ascii")
            sym_f = td / "sym.json"
            os.symlink(real_f, sym_f)
            r_sf = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(sym_f)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_sf.returncode, 2)

            real_d = td / "real_d"
            real_d.mkdir()
            sym_d = td / "sym_d"
            os.symlink(real_d, sym_d)
            r_sd = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(sym_d / "clean.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_sd.returncode, 2)

            # Builder fail-fast BEFORE Piper/Chrome/ffmpeg launch
            r_b1 = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    builder,
                    "--v25-e2e-stage",
                    str(td),
                    "--v25-pages-stage",
                    str(td),
                    "--out-dir",
                    str(td / "secret_dir"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_b1.returncode, 2)
            r_b2 = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    builder,
                    "--v25-e2e-stage",
                    str(td),
                    "--v25-pages-stage",
                    str(td),
                    "--out-dir",
                    str(STAGE_ROOT),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_b2.returncode, 2)

    def test_07_cli_verifier_writes_safe_external_receipt(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v25_demo_video.py")
        with tempfile.TemporaryDirectory(prefix="vs25v_ok_") as tmpdir:
            out_j = Path(tmpdir) / "demo_audit_receipt.json"
            proc = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(out_j)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue(out_j.is_file())
            parsed = json.loads(out_j.read_text(encoding="ascii"))
            self.assertEqual(parsed["status"], "VERISUBNET_V25_DEMO_VIDEO_VERIFIED")
            self.assertTrue(parsed["ok"])


if __name__ == "__main__":
    unittest.main()
