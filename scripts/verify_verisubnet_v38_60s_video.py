#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.8.0 -- Fail-Closed Zero-Write Verifier for 60-Second HackQuest 2026
Bittensor Global Hackathon Showcase Video Pack (60+ Rules Milestone).

100% Pure Python 3.10+ stdlib (zero third-party PyPI deps, zero writes to stage tree,
zero assert, zero bare except, Day-1 TMPDIR/TEMP/TMP env guard + pure-ASCII/strip +
pre-lstat //root & ///run + os.access + OSError -> rc=2).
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

from build_verisubnet_v38_60s_video import (
    CONTACT_REL,
    KEYFRAME_TARGETS,
    LIVE_CORE_COMMIT_SHORT,
    LIVE_HACKQUEST_VIDEO_URL,
    LIVE_PAGES_COMMIT_SHORT,
    MAX_MP4_BYTES,
    MP4_REL,
    PINNED_FINNEY_SNAPSHOT_SHA256,
    PINNED_LICENSE_SHA256,
    PINNED_V38_ACTION_YML_SHA256,
    PINNED_V38_CORE_DIGEST_SHA256,
    PINNED_V38_CORE_SHA256SUMS_SHA256,
    PINNED_V38_LIVE_DECK_PDF_SHA256,
    PINNED_V38_LIVE_FIG1_PNG_SHA256,
    PINNED_V38_LIVE_FIG2_PNG_SHA256,
    PINNED_V38_LIVE_PAGES_SUMS_SHA256,
    PINNED_V38_LIVE_PORTAL_DATA_SHA256,
    PINNED_V38_PATCH_SHA256,
    PINNED_V38_REPORT_JSON_SHA256,
    PINNED_V38_SARIF_JSON_SHA256,
    SCRIPT_MD_REL,
    SRT_REL,
    TOTAL_FRAMES,
    check_zero_paid_gpu_env,
    enforce_safe_tmp_env,
    sha256_file,
    validate_safe_input_path,
    validate_safe_out_path,
)

EXPECTED_STAGE_FILES: List[str] = sorted(
    [
        SCRIPT_MD_REL,
        "LICENSE",
        "README_V38_60S_SHOWCASE_VIDEO.md",
        SRT_REL,
        MP4_REL,
        CONTACT_REL,
        *[rel for _, rel in KEYFRAME_TARGETS],
        "scripts/build_verisubnet_v38_60s_video.py",
        "scripts/verify_verisubnet_v38_60s_video.py",
        "tests/test_verisubnet_v38_60s_video.py",
    ]
)

FORBIDDEN_OVERLAY_PATHS = (
    "README.md",
    "README_V35_150S_DEMO_VIDEO.md",
    "README_V37_PAGES_AND_DECK.md",
    "README_V38_PAGES_AND_DECK.md",
    "README_V38_XSTAKE_POW_DISSOLVE_HYPER_EVM.md",
    "VERISUBNET_V35_150S_SCRIPT.md",
    "verisubnet_v35_150s_captions.srt",
    "media/verisubnet_v35_150s_flagship_demo_video.mp4",
    "media/contact_sheet_verisubnet_v35_150s_9beats_1920x1080.png",
    "media/fig1_verisubnet_v38_xstake_pow_dissolve_hyper_300dpi.png",
    "media/fig2_verisubnet_v38_evm_62rule_sarif_and_patch_300dpi.png",
    "scripts/build_v38_pages_data.py",
    "scripts/generate_v38_deck_and_figures.py",
    "scripts/playwright_e2e_v38_pages.py",
    "scripts/verify_v38_pages_and_deck.py",
    "tests/test_v38_pages_and_deck.py",
    "action.yml",
    "benchmarks",
    "fixtures",
    "tools",
    "docs",
    "deck",
    ".github",
)

PINNED_MP4_SHA256 = "53ff10024decbe7ddc78c6b13e935d03ef475a7a104e38875205760c9433b8cf"
PINNED_CONTACT_SHEET_SHA256 = "0e31f9dcbc4eb756e31f265971cc09c75abcd13b1af222fb2d7e7ea531c728cd"
PINNED_KEYFRAME_SHA256S: Dict[str, str] = {
    "media/keyframe_vs38_01_cover_62rules_live_89de6095.png": "8072b6931cf9c0de0f9e6ea12d463ac45c9608cb86fd088b25e04ccb2f349131",
    "media/keyframe_vs38_02_5suites_112k_tao_to_zero_rao.png": "404da291f6daa53540b31336b711a891142d350ccd860ac470d1c11d3693bbb1",
    "media/keyframe_vs38_03_live_cli_194_tests_and_patch_5to0.png": "91150f21a01ee1e8d7cb82df09df5b42fa88d62fcb8aea3d7db0ce2d2a748a58",
    "media/keyframe_vs38_04_fig1_300dpi_and_16pool_finney_matrix.png": "59e14cb9fa8aa150390c4d6263b14ef779142f311bb6d521ea0a483da718ddbb",
    "media/keyframe_vs38_05_live_workbench_62r_277f_sarif_16pills.png": "2f7e15280da6849626eb368be39de47111c5ba3c670b2c2744d3dac5532ac429",
    "media/keyframe_vs38_06_live_workbench_5to0_autofix_50mode_ci.png": "c7d08f7b3c3aa8e2d8203425bca060e4c72b8fcb7a1bc58c4a75938a3513a1b2",
    "media/keyframe_vs38_07_live_rfc6962_merkle_and_bigint_yuma.png": "db59c33eb0bb2bd047f346cf5fbe84e741423846a7051d6c5a14d57297a4507a",
    "media/keyframe_vs38_08_1to1_live_triad_and_honest_scope.png": "b27e39e11aac5521fc960db506528ffdef3211a47108cba0bc679a8f385388c8",
}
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
        r"(?:#(?:474|475|476|477|478|479|480|11223|11248|11251|11253|11264|11265|11266|"
        + r"11284|11286|11302|11304|11314|11317|11318)\b|"
        + r"INC-"
        + r"01|"
        + r"ro"
        + r"-nobody|"
        + r"bw"
        + r"rap|"
        + r"t4-"
        + r"design-ops|"
        + r"t1-"
        + r"apex|"
        + r"t1-"
        + r"prize-critic|"
        + r"t3-"
        + r"judge|"
        + r"t4-"
        + r"sec)",
        re.IGNORECASE,
    )


def parse_png_dims(png_path: Path) -> Tuple[int, int]:
    try:
        raw = png_path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Unable to read PNG '{png_path}': {exc}") from exc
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
    cue_durations_ms: List[int] = []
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
        dur_ms = e_ms - s_ms
        if dur_ms <= 0:
            errs.append(f"SRT block {idx} non-positive duration ({s_ms} -> {e_ms})")
        else:
            cue_durations_ms.append(dur_ms)
            if dur_ms < 4000 or dur_ms > 12000:
                errs.append(
                    f"SRT block {idx} duration outside [4000, 12000] ms broadcast gate: {dur_ms} ms"
                )
        if prev_end >= 0 and s_ms < prev_end:
            errs.append(f"SRT block {idx} overlaps prior cue ({s_ms} < {prev_end})")
        if first_start < 0:
            first_start = s_ms
        last_end = e_ms
        prev_end = e_ms

    if len(blocks) != 8:
        errs.append(f"Expected 8 SRT cues for 60s Showcase Video, found {len(blocks)}")
    if first_start < 0 or first_start > 1000:
        errs.append(f"First SRT cue starts too late: {first_start} ms")
    if last_end < 59000 or last_end > 60100:
        errs.append(f"Last SRT cue outside [59.0s, 60.1s]: {last_end} ms")
    return {
        "cue_count": len(blocks),
        "first_start_ms": first_start,
        "last_end_ms": last_end,
        "min_cue_ms": min(cue_durations_ms) if cue_durations_ms else 0,
        "max_cue_ms": max(cue_durations_ms) if cue_durations_ms else 0,
        "cue_durations_ms": cue_durations_ms,
    }


def check_moov_before_mdat(mp4_path: Path) -> Tuple[bool, int, int]:
    moov_pos = -1
    mdat_pos = -1
    sz = mp4_path.stat().st_size
    with mp4_path.open("rb") as f:
        pos = 0
        while pos + 8 <= sz:
            f.seek(pos)
            hdr = f.read(8)
            if len(hdr) < 8:
                break
            box_size, box_type = struct.unpack(">I4s", hdr)
            if box_size == 1:
                ext = f.read(8)
                if len(ext) < 8:
                    break
                box_size = struct.unpack(">Q", ext)[0]
            elif box_size == 0:
                box_size = sz - pos
            if box_type == b"moov" and moov_pos < 0:
                moov_pos = pos
            elif box_type == b"mdat" and mdat_pos < 0:
                mdat_pos = pos
            if box_size < 8:
                break
            pos += box_size
    return (moov_pos >= 0 and mdat_pos >= 0 and moov_pos < mdat_pos), moov_pos, mdat_pos


def audit_mp4(mp4_path: Path, errs: List[str]) -> Dict[str, Any]:
    size_bytes = mp4_path.stat().st_size
    if size_bytes <= 0 or size_bytes > MAX_MP4_BYTES:
        errs.append(f"MP4 size out of bounds (0, {MAX_MP4_BYTES}]: {size_bytes}")

    faststart_ok, moov_pos, mdat_pos = check_moov_before_mdat(mp4_path)
    if not faststart_ok:
        errs.append(f"MP4 missing +faststart (moov={moov_pos}, mdat={mdat_pos})")

    ffprobe_bin = shutil.which("ffprobe") or "/usr/bin/ffprobe"
    ffmpeg_bin = shutil.which("ffmpeg") or "/usr/bin/ffmpeg"
    if not Path(ffprobe_bin).is_file() or not Path(ffmpeg_bin).is_file():
        errs.append("ffprobe/ffmpeg not installed in runtime environment")
        return {"bytes": size_bytes, "moov_early_faststart": faststart_ok}

    pr = subprocess.run(
        [
            ffprobe_bin,
            "-v",
            "error",
            "-show_entries",
            "format=duration,size:stream=codec_type,codec_name,width,height,pix_fmt,r_frame_rate,nb_frames,sample_rate,channels,duration",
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
        return {"bytes": size_bytes, "moov_early_faststart": faststart_ok}

    meta = json.loads(pr.stdout)
    streams = meta.get("streams", [])
    v_streams = [s for s in streams if s.get("codec_type") == "video"]
    a_streams = [s for s in streams if s.get("codec_type") == "audio"]
    fmt = meta.get("format", {})
    dur = float(fmt.get("duration", 0.0))

    if len(v_streams) != 1 or len(a_streams) != 1:
        errs.append(f"Expected 1 video + 1 audio stream, found v={len(v_streams)} a={len(a_streams)}")
        return {"bytes": size_bytes, "moov_early_faststart": faststart_ok, "duration_sec": dur}

    vs, aus = v_streams[0], a_streams[0]
    v_dur = float(vs.get("duration", 0.0))
    a_dur = float(aus.get("duration", 0.0))

    if vs.get("codec_name") != "h264" or vs.get("pix_fmt") != "yuv420p":
        errs.append(f"Unexpected video codec/pix_fmt: {vs.get('codec_name')}/{vs.get('pix_fmt')}")
    if int(vs.get("width", 0)) != 1920 or int(vs.get("height", 0)) != 1080:
        errs.append(f"Unexpected video resolution: {vs.get('width')}x{vs.get('height')}")
    if vs.get("r_frame_rate") != "30/1":
        errs.append(f"Unexpected video frame rate: {vs.get('r_frame_rate')}")
    nb_frames = int(vs.get("nb_frames", 0))
    if nb_frames != TOTAL_FRAMES:
        errs.append(f"Expected exact {TOTAL_FRAMES} video frames for 60s@30fps, got {nb_frames}")

    if aus.get("codec_name") != "aac" or int(aus.get("sample_rate", 0)) != 48000 or int(aus.get("channels", 0)) != 2:
        errs.append(
            f"Unexpected audio stream: codec={aus.get('codec_name')} sr={aus.get('sample_rate')} ch={aus.get('channels')}"
        )
    if abs(dur - 60.0) > 0.15 or dur > 60.05:
        errs.append(f"Container duration outside exact 60.00s cap (<=60.05s, +/-0.15s): {dur:.3f}s")
    if abs(v_dur - 60.0) > 0.15 or v_dur > 60.05:
        errs.append(f"Video stream duration outside exact 60.00s cap (<=60.05s, +/-0.15s): {v_dur:.3f}s")
    if abs(a_dur - 60.0) > 0.15 or a_dur > 60.05:
        errs.append(f"Audio stream duration outside exact 60.00s cap (<=60.05s, +/-0.15s): {a_dur:.3f}s")

    ad = subprocess.run(
        [
            ffmpeg_bin,
            "-nostdin",
            "-hide_banner",
            "-nostats",
            "-i",
            str(mp4_path),
            "-vf",
            "blackdetect=d=0.5:pix_th=0.10",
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
    if ad.returncode != 0:
        errs.append(f"ffmpeg full decode/audio/black audit failed (rc={ad.returncode})")

    m_mean = re.search(r"mean_volume:\s*([+-]?\d+(?:\.\d+)?)\s*dB", ad.stderr)
    m_max = re.search(r"max_volume:\s*([+-]?\d+(?:\.\d+)?)\s*dB", ad.stderr)
    sil_hits = re.findall(r"silence_duration:\s*([0-9.]+)", ad.stderr)
    blk_hits = re.findall(r"black_duration:\s*([0-9.]+)", ad.stderr)

    mean_db = float(m_mean.group(1)) if m_mean else -99.0
    max_db = float(m_max.group(1)) if m_max else 0.0

    if not (-18.0 <= mean_db <= -16.0):
        errs.append(f"Audio mean_volume outside [-18.0, -16.0] dBFS: {mean_db} dB")
    if max_db > -1.0:
        errs.append(f"Audio headroom below 1.0 dB (max_volume > -1.0 dBFS): {max_db} dB")
    if sil_hits:
        errs.append(f"Dead silence segments (>= 2.0s below -45 dB) detected: {sil_hits}")
    if blk_hits:
        errs.append(f"Black frame segments (>= 0.5s) detected: {blk_hits}")

    return {
        "bytes": size_bytes,
        "duration_sec": round(dur, 4),
        "moov_early_faststart": faststart_ok,
        "video": {
            "codec": vs.get("codec_name"),
            "pix_fmt": vs.get("pix_fmt"),
            "width": int(vs.get("width", 0)),
            "height": int(vs.get("height", 0)),
            "r_frame_rate": vs.get("r_frame_rate"),
            "nb_frames": nb_frames,
            "duration_sec": round(v_dur, 4),
        },
        "audio": {
            "codec": aus.get("codec_name"),
            "sample_rate": int(aus.get("sample_rate", 0)),
            "channels": int(aus.get("channels", 0)),
            "duration_sec": round(a_dur, 4),
        },
        "audio_quality": {
            "mean_volume_db": mean_db,
            "max_volume_db": max_db,
            "dead_silence_segments_ge_2s": len(sil_hits),
            "black_segments_ge_0p5s": len(blk_hits),
        },
    }


def verify_stage(check_sums: bool = True, stage_root: Optional[Path] = None) -> Tuple[bool, Dict[str, Any]]:
    root = STAGE_ROOT if stage_root is None else stage_root
    errs: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    for forbidden in FORBIDDEN_OVERLAY_PATHS:
        if (root / forbidden).exists():
            errs.append(f"Conflicting/forbidden path in VeriSubnet V3.8 60s Video overlay stage: {forbidden}")

    symlinks: List[str] = []
    found_files: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for d in list(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                symlinks.append(full_d.relative_to(root).as_posix())
        for fn in sorted(filenames):
            full_f = Path(dirpath) / fn
            rel = full_f.relative_to(root).as_posix()
            if full_f.is_symlink():
                symlinks.append(rel)
                continue
            if rel != "SHA256SUMS.txt":
                found_files.append(rel)
            if rel.endswith(".png") or rel.endswith(".mp4"):
                continue
            try:
                raw = full_f.read_bytes()
            except OSError as exc:
                errs.append(f"Unable to read {rel}: {exc}")
                continue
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

    pin_checks: List[Tuple[str, str]] = [
        ("LICENSE", PINNED_LICENSE_SHA256),
        (MP4_REL, PINNED_MP4_SHA256),
        (CONTACT_REL, PINNED_CONTACT_SHEET_SHA256),
        *[(rel, PINNED_KEYFRAME_SHA256S[rel]) for _, rel in KEYFRAME_TARGETS],
    ]
    placeholder_tok = "PEND" + "ING_VS38_60S_"
    for rel, exp in pin_checks:
        p = root / rel
        if exp.startswith(placeholder_tok) or not re.fullmatch(r"[0-9a-f]{64}", exp):
            errs.append(f"Unpinned or invalid SHA-256 for {rel}")
        elif not p.is_file():
            errs.append(f"Missing required asset: {rel}")
        else:
            try:
                got_h = sha256_file(p)
            except ValueError as exc:
                errs.append(str(exc))
                continue
            if got_h != exp:
                errs.append(f"SHA-256 pin mismatch for {rel}: {got_h} != {exp}")

    png_dims: Dict[str, List[int]] = {}
    for rel in EXPECTED_STAGE_FILES:
        if rel.endswith(".png"):
            p = root / rel
            if p.is_file():
                try:
                    w, h = parse_png_dims(p)
                except ValueError as exc:
                    errs.append(str(exc))
                    continue
                png_dims[rel] = [w, h]
                if (w, h) != (1920, 1080):
                    errs.append(f"PNG dimension mismatch on {rel}: {w}x{h} != 1920x1080")

    mp4_p = root / MP4_REL
    mp4_info = audit_mp4(mp4_p, errs) if mp4_p.is_file() else {}

    srt_p = root / SRT_REL
    srt_info = audit_srt(srt_p, errs) if srt_p.is_file() else {}

    jargon_hits: List[str] = []
    for pub_rel in (
        "README_V38_60S_SHOWCASE_VIDEO.md",
        SCRIPT_MD_REL,
        SRT_REL,
    ):
        p = root / pub_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            if placeholder_tok in txt:
                errs.append(f"{pub_rel}: unreplaced placeholder token")
            for m in jargon_re.finditer(txt):
                jargon_hits.append(f"{pub_rel}:{m.group(0)}")
    if jargon_hits:
        errs.append(f"Internal jargon leaked into public files: {jargon_hits}")

    for doc_rel in ("README_V38_60S_SHOWCASE_VIDEO.md", SCRIPT_MD_REL):
        p = root / doc_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            for req in (
                "V3.8.0",
                "60.00s",
                "62",
                "277",
                "112,840.394082676",
                "320/320",
                "194/194",
                "50",
                "5 -> 0",
                "TMPDIR",
                "LOCAL_SIMULATION_BENCHMARK",
                "claimed_zero_days = 0",
                "live_mainnet_tao_claimed = false",
                "testnet_deployed = false",
                "onchain_extrinsics_broadcast = false",
                "fabricated_tx_hashes = 0",
                LIVE_CORE_COMMIT_SHORT,
                LIVE_PAGES_COMMIT_SHORT,
                LIVE_HACKQUEST_VIDEO_URL,
                PINNED_FINNEY_SNAPSHOT_SHA256[:8],
                PINNED_V38_CORE_SHA256SUMS_SHA256[:8],
                PINNED_V38_REPORT_JSON_SHA256[:8],
                PINNED_V38_CORE_DIGEST_SHA256[:8],
                PINNED_V38_SARIF_JSON_SHA256[:8],
                PINNED_V38_PATCH_SHA256[:8],
                PINNED_V38_ACTION_YML_SHA256[:8],
                PINNED_V38_LIVE_PAGES_SUMS_SHA256[:8],
                PINNED_V38_LIVE_PORTAL_DATA_SHA256[:8],
                PINNED_V38_LIVE_DECK_PDF_SHA256[:8],
                PINNED_V38_LIVE_FIG1_PNG_SHA256[:8],
                PINNED_V38_LIVE_FIG2_PNG_SHA256[:8],
                "staged",
            ):
                if req not in txt:
                    errs.append(f"{doc_rel}: missing required V3.8 metric/disclosure '{req}'")

    sums_verified = 0
    if check_sums:
        sums_p = root / "SHA256SUMS.txt"
        if not sums_p.is_file():
            errs.append("Missing SHA256SUMS.txt")
        else:
            seen: List[str] = []
            for raw_ln in sums_p.read_text(encoding="ascii").splitlines():
                if not raw_ln.strip():
                    continue
                m = re.fullmatch(r"([0-9a-f]{64})  (.+)", raw_ln)
                if not m:
                    errs.append(f"Malformed SHA256SUMS.txt line: {raw_ln!r}")
                    continue
                exp_h, rel = m.group(1), m.group(2)
                seen.append(rel)
                target = root / rel
                if not target.is_file():
                    errs.append(f"SHA256SUMS entry missing on disk: {rel}")
                elif sha256_file(target) != exp_h:
                    errs.append(f"SHA256SUMS mismatch on {rel}")
                else:
                    sums_verified += 1
            if sorted(seen) != sorted(EXPECTED_STAGE_FILES):
                errs.append("SHA256SUMS.txt file list does not match EXPECTED_STAGE_FILES")

    ok = len(errs) == 0
    report: Dict[str, Any] = {
        "ok": ok,
        "status": "VERISUBNET_V38_60S_SHOWCASE_VIDEO_VERIFIED" if ok else "VERIFICATION_FAILED",
        "stage_files_expected": len(EXPECTED_STAGE_FILES),
        "sha256sums_verified_count": sums_verified,
        "png_count_1920x1080": len(png_dims),
        "public_jargon_hits": len(jargon_hits),
        "mp4": mp4_info,
        "srt": srt_info,
        "errors": errs,
    }
    return ok, report


def main(argv: Optional[List[str]] = None) -> int:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2
    tmp_err = enforce_safe_tmp_env()
    if tmp_err:
        print(json.dumps({"ok": False, "error": tmp_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        description="Fail-closed verifier for VeriSubnet V3.8.0 60s HackQuest Showcase Video."
    )
    parser.add_argument("--stage-root", type=str, default=str(STAGE_ROOT), help="Read-only stage root to verify.")
    parser.add_argument("--no-sums", action="store_true", help="Skip SHA256SUMS.txt verification.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for audit receipt JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    try:
        stage_p = validate_safe_input_path(args.stage_root, "stage-root", expect_dir=True)
        if args.out_json:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False)
    except (ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    ok, report = verify_stage(check_sums=not args.no_sums, stage_root=stage_p)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="ascii", newline="\n")
            os.chmod(out_path, 0o644)
        except OSError as exc:
            print(json.dumps({"ok": False, "error": f"Failed writing receipt: {exc}"}, sort_keys=True), file=sys.stderr)
            return 2
    print(rendered, end="")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
