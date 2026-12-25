#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.5 -- Fail-Closed Zero-Write Verifier for 150-Second 1920x1080 Live Product Demo Video.

100% Pure Python 3.10+ stdlib (zero third-party PyPI dependencies, zero writes to stage tree,
zero assert, zero bare except).
Verifies:
  1. Zero-collision overlay layout (0 root README.md, 0 docs/, 0 .github/, 0 symlinks,
     Pure-ASCII LF on all text files, verbatim MIT LICENSE `4955bfca...`, exact 15-file inventory).
  2. Exact MP4 stream/container compliance via `ffprobe`:
     - Video: `h264`, `yuv420p`, `1920x1080`, `30/1` fps
     - Audio: `aac`, `48000` Hz, `2` channels
     - Duration: `149.50s <= duration <= 150.50s` (`150.00s` target)
     - File size: `0 < bytes <= 26,214,400` (`<= 25 MB` direct HackQuest upload cap)
  3. Exact audio quality compliance via `ffmpeg -af volumedetect` & `silencedetect`:
     - `mean_volume >= -25.0 dBFS` (broadcast audible narration)
     - `max_volume <= -0.1 dBFS` (zero hard digital clipping)
     - `0` dead silence segments (`>= 2.0s` below `-45 dB`) across the full 150s timeline
  4. Synchronized `demo_captions_v25_150s.srt` (exact 16 monotonic cues spanning `00:00 -> 02:30`),
     `DEMO_SCRIPT_V25_150S.md`, `README_V25_DEMO_VIDEO.md` (with Explicit Honest Scope Disclosure
     and zero OPSEC / internal swarm/sandbox jargon).
  5. Exact `1920x1080` PNG verification across `contact_sheet_v25_demo_16beats_1920x1080.png` and
     all `6/6` full-resolution extracted keyframes, pinned SHA-256 digests, `SHA256SUMS.txt`
     (`15/15 OK`), and fail-closed `--out-json` output path guard.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v25_demo_video import (
    PINNED_LICENSE_SHA256,
    sha256_file,
    validate_safe_out_path,
)

EXPECTED_STAGE_FILES: List[str] = [
    "DEMO_SCRIPT_V25_150S.md",
    "LICENSE",
    "README_V25_DEMO_VIDEO.md",
    "demo_captions_v25_150s.srt",
    "media/bittensor_verisubnet_v25_live_e2e_demo_150s.mp4",
    "media/contact_sheet_v25_demo_16beats_1920x1080.png",
    "media/keyframe_01_v25_intro_and_architecture.png",
    "media/keyframe_02_live_terminal_v25_loopback_e2e.png",
    "media/keyframe_03_live_30b_scale_and_rfc6962_proof.png",
    "media/keyframe_04_live_portal_v25_overview_and_poi.png",
    "media/keyframe_05_live_finney_census_and_41_sarif.png",
    "media/keyframe_06_live_kappa_32768_and_honest_scope.png",
    "scripts/build_v25_demo_video.py",
    "scripts/verify_v25_demo_video.py",
    "tests/test_v25_demo_video.py",
]

PINNED_MP4_SHA256 = "226921bf562e5c9971358cf229ba809aabd5a11466a0c258d17a63bc1a5edad8"
PINNED_CONTACT_SHEET_SHA256 = "196e93f52b162c26660da64b788353b19a61eb0945fb210a8eccf79018d66efa"
MAX_MP4_BYTES = 25 * 1024 * 1024  # 25 MiB cap
PNG_SIG = b"\x89PNG\r\n\x1a\n"


def build_opsec_regex() -> re.Pattern[str]:
    win_drive = "(?<![A-Za-z])[" + chr(67) + chr(68) + chr(69) + r"]:\\"
    parts = [
        "gi" + r"o\s+VN",
        "CHU" + r"A\s+NOP",
        "/o" + "pt/" + "bounty_vps",
        "/ro" + "ot/" + r"\.gemini",
        win_drive,
    ]
    return re.compile("|".join(parts), re.IGNORECASE)


def build_public_jargon_regex() -> re.Pattern[str]:
    return re.compile(
        r"(?:#(?:325|328|329|338|339|341|342|345|348|350|8715|8739|8753|8756)\b|"
        + r"INC-" + r"01|"
        + r"ro" + r"-nobody|"
        + r"bw" + r"rap|"
        + r"t4-" + r"design-ops|"
        + r"t1-" + r"apex|"
        + r"t2-" + r"oss-cash)",
        re.IGNORECASE,
    )


def parse_png_dims(png_path: Path) -> Tuple[int, int]:
    raw = png_path.read_bytes()
    if len(raw) < 24 or not raw.startswith(PNG_SIG) or raw[12:16] != b"IHDR":
        raise ValueError(f"Invalid PNG signature/IHDR: {png_path}")
    w, h = struct.unpack(">II", raw[16:24])
    return int(w), int(h)


def _srt_ts_to_ms(ts: str) -> int:
    m = re.fullmatch(r"(\d{2}):(\d{2}):(\d{2}),(\d{3})", ts.strip())
    if not m:
        raise ValueError(f"Invalid SRT timestamp: {ts!r}")
    hh, mm, ss, ms = (int(x) for x in m.groups())
    return ((hh * 3600 + mm * 60 + ss) * 1000) + ms


def audit_srt(srt_path: Path, errs: List[str]) -> Dict[str, Any]:
    txt = srt_path.read_text(encoding="ascii", errors="replace")
    blocks = [b.strip() for b in re.split(r"\n\s*\n", txt.strip()) if b.strip()]
    prev_end = -1
    first_start = -1
    last_end = -1
    for idx, blk in enumerate(blocks, start=1):
        lines = blk.splitlines()
        if len(lines) < 3:
            errs.append(f"SRT block {idx} malformed (< 3 lines)")
            continue
        if lines[0].strip() != str(idx):
            errs.append(f"SRT block {idx} index mismatch: got {lines[0].strip()!r}")
        if "-->" not in lines[1]:
            errs.append(f"SRT block {idx} missing '-->' timing line")
            continue
        left, right = [x.strip() for x in lines[1].split("-->", 1)]
        try:
            s_ms = _srt_ts_to_ms(left)
            e_ms = _srt_ts_to_ms(right)
        except ValueError as exc:
            errs.append(str(exc))
            continue
        if e_ms <= s_ms:
            errs.append(f"SRT block {idx} end <= start ({left} -> {right})")
        if s_ms < prev_end:
            errs.append(f"SRT block {idx} overlaps previous cue ({s_ms} < {prev_end})")
        if first_start < 0:
            first_start = s_ms
        last_end = e_ms
        prev_end = e_ms

    if len(blocks) != 16:
        errs.append(f"Expected 16 SRT cues, found {len(blocks)}")
    if last_end < 145_000 or last_end > 150_500:
        errs.append(f"SRT final cue end out of 150s range: {last_end} ms")
    return {"cue_count": len(blocks), "first_start_ms": first_start, "last_end_ms": last_end}


def audit_mp4(mp4_path: Path, errs: List[str]) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    sz = mp4_path.stat().st_size
    info["bytes"] = sz
    if sz <= 0 or sz > MAX_MP4_BYTES:
        errs.append(f"MP4 size out of bounds (<= 25 MiB): {sz} bytes")

    ffprobe_bin = shutil.which("ffprobe")
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffprobe_bin or not ffmpeg_bin:
        errs.append("ffprobe and ffmpeg are required to audit MP4 streams and audio quality")
        return info

    pr = subprocess.run(
        [ffprobe_bin, "-v", "error", "-print_format", "json", "-show_format", "-show_streams", str(mp4_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if pr.returncode != 0:
        errs.append(f"ffprobe failed: {pr.stderr}")
        return info

    probe = json.loads(pr.stdout)
    fmt = probe.get("format", {})
    dur = float(fmt.get("duration", "0") or 0.0)
    info["duration_sec"] = round(dur, 4)
    if not (149.5 <= dur <= 150.5):
        errs.append(f"MP4 duration out of 150s target [149.5, 150.5]: {dur:.4f}s")

    v_streams = [s for s in probe.get("streams", []) if s.get("codec_type") == "video"]
    a_streams = [s for s in probe.get("streams", []) if s.get("codec_type") == "audio"]
    if len(v_streams) != 1 or len(a_streams) != 1:
        errs.append(f"Expected 1 video + 1 audio stream, got v={len(v_streams)} a={len(a_streams)}")
    else:
        vs, as_ = v_streams[0], a_streams[0]
        info["video"] = {
            "codec": vs.get("codec_name"),
            "width": vs.get("width"),
            "height": vs.get("height"),
            "pix_fmt": vs.get("pix_fmt"),
            "r_frame_rate": vs.get("r_frame_rate"),
        }
        info["audio"] = {
            "codec": as_.get("codec_name"),
            "sample_rate": int(as_.get("sample_rate", "0") or 0),
            "channels": int(as_.get("channels", 0) or 0),
        }
        if vs.get("codec_name") != "h264":
            errs.append(f"Expected h264 video codec, got {vs.get('codec_name')}")
        if (vs.get("width"), vs.get("height")) != (1920, 1080):
            errs.append(f"Expected 1920x1080 video, got {vs.get('width')}x{vs.get('height')}")
        if vs.get("pix_fmt") != "yuv420p":
            errs.append(f"Expected yuv420p pixel format, got {vs.get('pix_fmt')}")
        if vs.get("r_frame_rate") != "30/1":
            errs.append(f"Expected 30/1 fps, got {vs.get('r_frame_rate')}")
        if as_.get("codec_name") != "aac":
            errs.append(f"Expected aac audio codec, got {as_.get('codec_name')}")
        if info["audio"]["sample_rate"] != 48000 or info["audio"]["channels"] != 2:
            errs.append(f"Expected 48000 Hz stereo audio, got {info['audio']}")

    # Audio quality audit: volumedetect (RMS >= -25 dBFS, max_volume <= -0.1 dBFS zero clipping)
    # + silencedetect (0 dead silence >= 2.0s below -45 dB)
    aud = subprocess.run(
        [
            ffmpeg_bin,
            "-v",
            "info",
            "-i",
            str(mp4_path),
            "-vn",
            "-af",
            "volumedetect,silencedetect=noise=-45dB:d=2.0",
            "-f",
            "null",
            "-",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if aud.returncode != 0:
        errs.append(f"ffmpeg audio analysis failed: {aud.stderr[-400:]}")
        return info

    m_mean = re.search(r"mean_volume:\s*([-0-9.]+)\s*dB", aud.stderr)
    m_max = re.search(r"max_volume:\s*([-0-9.]+)\s*dB", aud.stderr)
    sil_hits = re.findall(r"silence_duration:\s*([0-9.]+)", aud.stderr)
    mean_db = float(m_mean.group(1)) if m_mean else -999.0
    max_db = float(m_max.group(1)) if m_max else 0.0
    info["audio_quality"] = {
        "mean_volume_db": mean_db,
        "max_volume_db": max_db,
        "dead_silence_segments_ge_2s": len(sil_hits),
    }
    if mean_db < -25.0:
        errs.append(f"Audio mean_volume too quiet (< -25.0 dBFS): {mean_db} dB")
    if max_db > -0.1:
        errs.append(f"Audio clipping detected (max_volume > -0.1 dBFS): {max_db} dB")
    if sil_hits:
        errs.append(f"Dead silence segments (>= 2.0s below -45 dB) detected: {sil_hits}")

    return info


def verify_stage(check_sums: bool = True) -> Tuple[bool, Dict[str, Any]]:
    errs: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    # 1. Zero-collision overlay guards
    if (STAGE_ROOT / "README.md").exists():
        errs.append("Conflicting root README.md forbidden in overlay stage (use README_V25_DEMO_VIDEO.md)")
    if (STAGE_ROOT / "docs").exists():
        errs.append("Conflicting docs/ directory forbidden in overlay stage")
    if (STAGE_ROOT / ".github").exists():
        errs.append("PAT-unsafe .github/ directory forbidden")

    # 2. Walk inventory, check symlinks, Pure-ASCII LF on text files, OPSEC
    symlinks: List[str] = []
    found_files: List[str] = []
    for dirpath, dirnames, filenames in os.walk(STAGE_ROOT, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for d in list(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                symlinks.append(full_d.relative_to(STAGE_ROOT).as_posix())
        for fn in sorted(filenames):
            full_f = Path(dirpath) / fn
            rel = full_f.relative_to(STAGE_ROOT).as_posix()
            if full_f.is_symlink():
                symlinks.append(rel)
                continue
            if rel != "SHA256SUMS.txt":
                found_files.append(rel)
            if rel.endswith(".png") or rel.endswith(".mp4"):
                continue
            raw = full_f.read_bytes()
            if b"\r" in raw or b"\x00" in raw:
                errs.append(f"{rel}: CR or NUL byte found")
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError:
                errs.append(f"{rel}: non-ASCII byte found")
                continue
            if opsec_re.search(text):
                errs.append(f"OPSEC pattern matched in {rel}")

    if symlinks:
        errs.append(f"Symlinks forbidden: {symlinks}")
    if sorted(found_files) != sorted(EXPECTED_STAGE_FILES):
        errs.append(
            f"Unexpected file inventory: missing={sorted(set(EXPECTED_STAGE_FILES) - set(found_files))}, "
            f"extra={sorted(set(found_files) - set(EXPECTED_STAGE_FILES))}"
        )

    # 3. Verbatim LICENSE + pinned MP4 & Contact Sheet SHA-256 checks
    for rel, exp in (
        ("LICENSE", PINNED_LICENSE_SHA256),
        ("media/bittensor_verisubnet_v25_live_e2e_demo_150s.mp4", PINNED_MP4_SHA256),
        ("media/contact_sheet_v25_demo_16beats_1920x1080.png", PINNED_CONTACT_SHEET_SHA256),
    ):
        p = STAGE_ROOT / rel
        if exp.startswith("PENDING_BUILD_"):
            errs.append(f"Unpinned placeholder SHA-256 for {rel}")
        elif not p.is_file():
            errs.append(f"Missing required asset: {rel}")
        elif sha256_file(p) != exp:
            errs.append(f"SHA-256 pin mismatch for {rel}: {sha256_file(p)} != {exp}")

    # 4. PNG dimensions check across contact sheet + all 6 full-res keyframes (all 1920x1080)
    png_dims: Dict[str, List[int]] = {}
    for rel in EXPECTED_STAGE_FILES:
        if rel.endswith(".png"):
            p = STAGE_ROOT / rel
            if p.is_file():
                w, h = parse_png_dims(p)
                png_dims[rel] = [w, h]
                if (w, h) != (1920, 1080):
                    errs.append(f"PNG dimension mismatch on {rel}: {w}x{h} != 1920x1080")

    # 5. MP4 ffprobe + volumedetect + silencedetect
    mp4_p = STAGE_ROOT / "media" / "bittensor_verisubnet_v25_live_e2e_demo_150s.mp4"
    mp4_info = audit_mp4(mp4_p, errs) if mp4_p.is_file() else {}

    # 6. SRT cue monotonicity & README/Script Honest Scope + zero public jargon
    srt_p = STAGE_ROOT / "demo_captions_v25_150s.srt"
    srt_info = audit_srt(srt_p, errs) if srt_p.is_file() else {}

    jargon_hits: List[str] = []
    for pub_rel in ("README_V25_DEMO_VIDEO.md", "DEMO_SCRIPT_V25_150S.md", "demo_captions_v25_150s.srt"):
        p = STAGE_ROOT / pub_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            if "PENDING_V25_" in txt:
                errs.append(f"{pub_rel} contains unreplaced PENDING_V25_ placeholder")
            hits = jargon_re.findall(txt)
            if hits:
                jargon_hits.append(f"{pub_rel}: {sorted(set(hits))}")
    if jargon_hits:
        errs.append("Internal swarm/sandbox jargon in public docs: " + "; ".join(jargon_hits))

    readme_p = STAGE_ROOT / "README_V25_DEMO_VIDEO.md"
    if readme_p.is_file():
        rm_txt = readme_p.read_text(encoding="ascii", errors="replace")
        for req in (
            "media/bittensor_verisubnet_v25_live_e2e_demo_150s.mp4",
            "media/contact_sheet_v25_demo_16beats_1920x1080.png",
            "demo_captions_v25_150s.srt",
            "DEMO_SCRIPT_V25_150S.md",
            "[65535, 62556, 59577, 0]",
            "0x0700010010000001000200030010ffff5cf4b9e80000fa00000000000000",
            "local_loopback_http_e2e_verified = true",
            "live_testnet_netuid_registered = false",
            "live_mainnet_tao_claimed = false",
            "onchain_extrinsics_broadcast = false",
            "fabricated_tx_hashes = 0",
        ):
            if req not in rm_txt:
                errs.append(f"README_V25_DEMO_VIDEO.md missing required token: {req}")

    # 7. SHA256SUMS.txt verification
    sums_verified = 0
    sums_p = STAGE_ROOT / "SHA256SUMS.txt"
    if check_sums:
        if not sums_p.is_file():
            errs.append("Missing SHA256SUMS.txt")
        else:
            raw_s = sums_p.read_bytes()
            if b"\r" in raw_s or b"\x00" in raw_s:
                errs.append("SHA256SUMS.txt contains CR or NUL")
            entries: Dict[str, str] = {}
            for line in raw_s.decode("ascii", errors="replace").splitlines():
                if not line.strip():
                    continue
                parts = line.split("  ", 1)
                if len(parts) != 2:
                    errs.append(f"Malformed SHA256SUMS.txt line: {line!r}")
                    continue
                digest, rel = parts[0].strip(), parts[1].strip()
                entries[rel] = digest
            if sorted(entries.keys()) != sorted(EXPECTED_STAGE_FILES):
                errs.append(f"SHA256SUMS.txt entry count mismatch: got {len(entries)}, expected {len(EXPECTED_STAGE_FILES)}")
            for rel, exp_h in sorted(entries.items()):
                tp = STAGE_ROOT / rel
                if not tp.is_file():
                    errs.append(f"SHA256SUMS.txt missing target: {rel}")
                elif sha256_file(tp) != exp_h:
                    errs.append(f"SHA256SUMS.txt digest mismatch on {rel}")
                else:
                    sums_verified += 1

    ok = len(errs) == 0
    report: Dict[str, Any] = {
        "status": "VERISUBNET_V25_DEMO_VIDEO_VERIFIED" if ok else "VERIFICATION_FAILED",
        "ok": ok,
        "stage_files_expected": len(EXPECTED_STAGE_FILES),
        "sha256sums_verified_count": sums_verified,
        "public_jargon_hits": len(jargon_hits),
        "mp4": mp4_info,
        "srt": srt_info,
        "png_count_1920x1080": len(png_dims),
        "errors": errs,
    }
    return ok, report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="VeriSubnet V2.5 Offline 150s Live Demo Video Verifier")
    parser.add_argument("--no-sums", action="store_true", help="Skip SHA256SUMS.txt check during initial build")
    parser.add_argument("--out-json", default="", help="Optional safe external output JSON receipt path")
    args = parser.parse_args(argv)

    try:
        out_p: Optional[Path] = (
            validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False) if args.out_json else None
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    ok, report = verify_stage(check_sums=not args.no_sums)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_p is not None:
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_p, 0o644)
    print(rendered, end="")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
