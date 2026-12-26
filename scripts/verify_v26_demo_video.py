#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.6 -- Fail-Closed Zero-Write Verifier for 150-Second HackQuest Live Product Demo Video Pack.

100% Pure Python 3.10+ stdlib (zero third-party PyPI deps, zero writes to stage tree,
zero assert, zero bare except).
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

from build_v26_demo_video import (
    PINNED_LICENSE_SHA256,
    sha256_file,
    validate_safe_out_path,
)

EXPECTED_STAGE_FILES: List[str] = [
    "DEMO_SCRIPT_V26_150S.md",
    "LICENSE",
    "README_V26_DEMO_VIDEO.md",
    "demo_captions_v26_150s.srt",
    "media/bittensor_verisubnet_v26_live_demo_150s.mp4",
    "media/contact_sheet_v26_demo_16beats_1920x1080.png",
    "media/keyframe_v26_01_cover_and_v26_overview.png",
    "media/keyframe_v26_02_live_stress_cli_6400events.png",
    "media/keyframe_v26_03_live_poi_scaling_and_merkle.png",
    "media/keyframe_v26_04_live_bigint_kappa_lab.png",
    "media/keyframe_v26_05_live_finney_sarif_41_explorer.png",
    "media/keyframe_v26_06_honest_scope_and_closing.png",
    "scripts/build_v26_demo_video.py",
    "scripts/verify_v26_demo_video.py",
    "tests/test_v26_demo_video.py",
]

PINNED_MP4_SHA256 = "0d171d50850451bb01c4eb86f494ee08fc3ebac63b4ad6654d90c97a249cd3d0"
PINNED_CONTACT_SHEET_SHA256 = "c9748d1983a039915bf89f408379299e661fc7da6edd968de37e1027bbe1a8f3"
MAX_MP4_BYTES = 15 * 1024 * 1024  # 15 MiB cap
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
        r"(?:#(?:348|350|351|357|358|8886|8901|8943)\b|"
        + r"INC-" + r"01|"
        + r"ro" + r"-nobody|"
        + r"bw" + r"rap|"
        + r"t4-" + r"design-ops|"
        + r"t1-" + r"apex|"
        + r"Rule\s+10\d)",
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
            errs.append(f"SRT block {idx} non-positive duration: {s_ms} -> {e_ms}")
        if prev_end >= 0 and s_ms < prev_end:
            errs.append(f"SRT block {idx} overlaps previous cue: {s_ms} < {prev_end}")
        if first_start < 0:
            first_start = s_ms
        prev_end = e_ms
        last_end = e_ms

    if len(blocks) != 16:
        errs.append(f"SRT cue count mismatch: {len(blocks)} != 16")
    if last_end < 146_000 or last_end > 150_500:
        errs.append(f"SRT final timestamp out of 150s range: {last_end} ms")
    return {"cue_count": len(blocks), "first_start_ms": first_start, "last_end_ms": last_end}


def audit_mp4(mp4_path: Path, errs: List[str]) -> Dict[str, Any]:
    sz = mp4_path.stat().st_size
    if sz < 500_000:
        errs.append(f"MP4 suspiciously small: {sz} B")
    if sz > MAX_MP4_BYTES:
        errs.append(f"MP4 exceeds 15 MiB cap: {sz} > {MAX_MP4_BYTES}")

    head = mp4_path.read_bytes()[:262144]
    moov_pos = head.find(b"moov")
    mdat_pos = head.find(b"mdat")
    moov_early = moov_pos >= 0 and (mdat_pos < 0 or moov_pos < mdat_pos)
    if not moov_early:
        errs.append("MP4 missing early moov atom (+faststart)")

    ffprobe_bin = shutil.which("ffprobe") or "/usr/bin/ffprobe"
    ffmpeg_bin = shutil.which("ffmpeg") or "/usr/bin/ffmpeg"

    pr = subprocess.run(
        [
            ffprobe_bin,
            "-v",
            "error",
            "-show_entries",
            "format=duration,size:stream=codec_type,codec_name,width,height,pix_fmt,r_frame_rate,duration,nb_frames,sample_rate,channels",
            "-of",
            "json",
            str(mp4_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if pr.returncode != 0:
        errs.append(f"ffprobe failed: {pr.stderr}")
        return {"bytes": sz, "moov_early_faststart": moov_early}

    meta = json.loads(pr.stdout)
    fmt_dur = float(meta.get("format", {}).get("duration", 0.0))
    if not (149.2 <= fmt_dur <= 150.8):
        errs.append(f"MP4 container duration out of 150s band: {fmt_dur}")

    v_stream = next((s for s in meta.get("streams", []) if s.get("codec_type") == "video"), None)
    a_stream = next((s for s in meta.get("streams", []) if s.get("codec_type") == "audio"), None)
    if v_stream is None:
        errs.append("MP4 missing video stream")
        v_info: Dict[str, Any] = {}
    else:
        v_dur = float(v_stream.get("duration", 0.0))
        nb_frames = int(v_stream.get("nb_frames", 0))
        v_info = {
            "codec": v_stream.get("codec_name", ""),
            "width": int(v_stream.get("width", 0)),
            "height": int(v_stream.get("height", 0)),
            "pix_fmt": v_stream.get("pix_fmt", ""),
            "r_frame_rate": v_stream.get("r_frame_rate", ""),
            "duration_sec": round(v_dur, 4),
            "nb_frames": nb_frames,
        }
        if v_info["codec"] != "h264" or (v_info["width"], v_info["height"]) != (1920, 1080):
            errs.append(f"Unexpected video codec/resolution: {v_info}")
        if v_info["pix_fmt"] != "yuv420p" or v_info["r_frame_rate"] != "30/1":
            errs.append(f"Unexpected pix_fmt/fps: {v_info}")
        if v_dur < 149.2 or nb_frames < 4485:
            errs.append(f"Video stream truncated (frozen/black tail risk): dur={v_dur}, frames={nb_frames}")

    if a_stream is None:
        errs.append("MP4 missing audio stream")
        a_info: Dict[str, Any] = {}
    else:
        a_dur = float(a_stream.get("duration", 0.0))
        a_info = {
            "codec": a_stream.get("codec_name", ""),
            "sample_rate": int(a_stream.get("sample_rate", 0)),
            "channels": int(a_stream.get("channels", 0)),
            "duration_sec": round(a_dur, 4),
        }
        if a_info["codec"] != "aac" or a_info["sample_rate"] != 48000 or a_info["channels"] != 2:
            errs.append(f"Unexpected audio stream params: {a_info}")
        if a_dur < 149.2:
            errs.append(f"Audio stream truncated: dur={a_dur}")

    aq_p = subprocess.run(
        [
            ffmpeg_bin,
            "-hide_banner",
            "-nostats",
            "-i",
            str(mp4_path),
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
    m_mean = re.search(r"mean_volume:\s*([+-]?\d+(?:\.\d+)?)\s*dB", aq_p.stderr)
    m_max = re.search(r"max_volume:\s*([+-]?\d+(?:\.\d+)?)\s*dB", aq_p.stderr)
    sil_hits = re.findall(r"silence_duration:\s*([0-9.]+)", aq_p.stderr)

    mean_db = float(m_mean.group(1)) if m_mean else -99.0
    max_db = float(m_max.group(1)) if m_max else 0.0
    if not (-19.0 <= mean_db <= -17.0):
        errs.append(f"Audio mean_volume outside -18 dBFS +/- 1 dB target: {mean_db} dB")
    if max_db > -0.1:
        errs.append(f"Audio clipping risk (max_volume > -0.1 dBFS): {max_db} dB")
    if len(sil_hits) > 0:
        errs.append(f"Dead silence >= 2.0s detected: {sil_hits}")

    return {
        "bytes": sz,
        "duration_sec": round(fmt_dur, 4),
        "moov_early_faststart": moov_early,
        "video": v_info,
        "audio": a_info,
        "audio_quality": {
            "mean_volume_db": mean_db,
            "max_volume_db": max_db,
            "dead_silence_segments_ge_2s": len(sil_hits),
        },
    }


def verify_stage(stage_root: Path = STAGE_ROOT, check_sums: bool = True) -> Tuple[bool, Dict[str, Any]]:
    errs: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    # 1. Zero-collision overlay check
    for forbidden in ("README.md", "docs", "deck", ".github", "tools", "benchmarks", "action.yml"):
        if (stage_root / forbidden).exists():
            errs.append(f"Forbidden overlay collision path exists: {forbidden}")

    actual_files: List[str] = []
    for dp, dns, fns in os.walk(stage_root):
        if "__pycache__" in dns:
            errs.append(f"Forbidden __pycache__ under {dp}")
        for f in fns:
            p = Path(dp) / f
            if p.is_symlink():
                errs.append(f"Forbidden symlink: {p}")
            rel = p.relative_to(stage_root).as_posix()
            if rel != "SHA256SUMS.txt":
                actual_files.append(rel)
    actual_files.sort()

    expected_sorted = sorted(EXPECTED_STAGE_FILES)
    if actual_files != expected_sorted:
        errs.append(
            f"Stage file mismatch: missing={sorted(set(expected_sorted) - set(actual_files))} "
            f"extra={sorted(set(actual_files) - set(expected_sorted))}"
        )

    lic_p = stage_root / "LICENSE"
    if not lic_p.is_file() or sha256_file(lic_p) != PINNED_LICENSE_SHA256:
        errs.append("LICENSE SHA-256 mismatch")

    mp4_p = stage_root / "media" / "bittensor_verisubnet_v26_live_demo_150s.mp4"
    cs_p = stage_root / "media" / "contact_sheet_v26_demo_16beats_1920x1080.png"
    if mp4_p.is_file() and not PINNED_MP4_SHA256.startswith("PENDING_") and sha256_file(mp4_p) != PINNED_MP4_SHA256:
        errs.append("Pinned MP4 SHA-256 mismatch")
    if cs_p.is_file() and not PINNED_CONTACT_SHEET_SHA256.startswith("PENDING_") and sha256_file(cs_p) != PINNED_CONTACT_SHEET_SHA256:
        errs.append("Pinned contact sheet SHA-256 mismatch")

    # 2. PNG 1920x1080 verification (7 PNGs: contact sheet + 6 keyframes)
    png_1080 = 0
    for rel in expected_sorted:
        if rel.endswith(".png"):
            fp = stage_root / rel
            if fp.is_file():
                w, h = parse_png_dims(fp)
                if (w, h) != (1920, 1080):
                    errs.append(f"{rel} dims {w}x{h} != 1920x1080")
                else:
                    png_1080 += 1

    # 3. MP4 & SRT audit
    mp4_info = audit_mp4(mp4_p, errs) if mp4_p.is_file() else {}
    srt_p = stage_root / "demo_captions_v26_150s.srt"
    srt_info = audit_srt(srt_p, errs) if srt_p.is_file() else {}

    # 4. Pure-ASCII LF & Zero-OPSEC / Zero-Jargon scan
    public_jargon_hits = 0
    for rel in expected_sorted:
        if rel.endswith((".png", ".mp4")):
            continue
        fp = stage_root / rel
        if not fp.is_file():
            continue
        raw = fp.read_bytes()
        if b"\r" in raw or b"\x00" in raw:
            errs.append(f"CR or NUL byte in {rel}")
        try:
            txt = raw.decode("ascii")
        except UnicodeDecodeError:
            errs.append(f"Non-ASCII byte in {rel}")
            continue
        if rel in ("README_V26_DEMO_VIDEO.md", "DEMO_SCRIPT_V26_150S.md", "demo_captions_v26_150s.srt"):
            if opsec_re.search(txt):
                errs.append(f"OPSEC pattern hit in {rel}")
            if jargon_re.search(txt):
                public_jargon_hits += 1
                errs.append(f"Internal jargon hit in {rel}")
            if "PENDING_" in txt:
                errs.append(f"Unresolved PENDING_ placeholder in {rel}")

    # 5. SHA256SUMS.txt verification
    sums_verified = 0
    if check_sums:
        sums_p = stage_root / "SHA256SUMS.txt"
        if not sums_p.is_file():
            errs.append("Missing SHA256SUMS.txt")
        else:
            seen: List[str] = []
            for ln in sums_p.read_text(encoding="ascii").splitlines():
                if not ln.strip():
                    continue
                parts = ln.split("  ", 1)
                if len(parts) != 2:
                    errs.append(f"Malformed SHA256SUMS line: {ln!r}")
                    continue
                exp_h, rel_f = parts
                fp = stage_root / rel_f
                if not fp.is_file() or sha256_file(fp) != exp_h:
                    errs.append(f"SHA256SUMS mismatch for {rel_f}")
                else:
                    sums_verified += 1
                seen.append(rel_f)
            if sorted(seen) != expected_sorted or seen != sorted(seen):
                errs.append("SHA256SUMS.txt file list or ASCII sort order mismatch")

    report = {
        "ok": len(errs) == 0,
        "status": "VERISUBNET_V26_DEMO_VIDEO_VERIFIED" if len(errs) == 0 else "VERISUBNET_V26_DEMO_VIDEO_FAILED",
        "errors": errs,
        "stage_files_expected": len(expected_sorted),
        "sha256sums_verified_count": sums_verified,
        "png_count_1920x1080": png_1080,
        "public_jargon_hits": public_jargon_hits,
        "mp4": mp4_info,
        "srt": srt_info,
    }
    return len(errs) == 0, report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify VeriSubnet V2.6 150s Live Product Demo Video Pack.")
    parser.add_argument("--no-sums", action="store_true", help="Skip SHA256SUMS.txt check.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external output JSON path.")
    args = parser.parse_args(argv)

    out_json: Optional[Path] = None
    if args.out_json:
        try:
            out_json = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    ok, report = verify_stage(STAGE_ROOT, check_sums=not args.no_sums)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_json, 0o644)
    print(rendered, end="")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
