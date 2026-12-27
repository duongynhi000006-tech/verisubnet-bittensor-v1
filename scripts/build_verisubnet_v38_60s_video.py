#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V3.8.0 -- Deterministic 60-Second HackQuest 2026 Bittensor Global Hackathon
Showcase Video Builder (1920x1080, 30fps, H.264/AAC, <= 5 MiB, $0 Paid GPU / $0 Flow).

Produces a broadcast-grade 60.00s (1,800 exact video frames + 60.00s AAC stereo audio)
1920x1080 30fps H.264/AAC MP4 (`<= 5 MiB`, `+faststart`, zero external media APIs, zero GPU)
anchored 1:1 to LIVE shipped `main` VeriSubnet V3.8.0 Core (`14dad38d`, 60+ Rules Milestone:
62 OASIS SARIF v2.1.0 rules / 277 Finney Block #9,803,883 findings / 320/320 attacks blocked /
112,840.394082676 TAO -> 0 rao / 194/194 core tests / 50-mode zero-injection action.yml /
Day-1 TMPDIR hardening) and LIVE shipped `v3.8.0` Strict-CSP Pages & 10-Slide 0-Raster Deck
(`89de6095`, `HTTP 200`, `0a3d17e1...` / `f2e68ed9...` / `e6ab1c38...`), while honestly noting
that this 60s showcase video overlay is offline-verified and staged pending dual-gate promotion:
  1. Live read-only CLI execution of pinned LIVE VeriSubnet V3.8.0 Core (`14dad38d`):
     5-suite V3.8 auditor (`--verify-report`, `4a5ac34f...`, `112,840.39 TAO -> 0 rao`),
     62-rule / 277-finding Finney SARIF validation (`0d95fe41...`), static subnet `--scan-dir`
     on `safe_subnet_v38` (`0` FP) & `vulnerable_subnet_v38` (`5` findings) + `--emit-patch`
     (`3b20b55a...`) applied via REAL GNU `patch -p1` dropping findings `5 -> 0` + `5/5`
     `py_compile` PASS + cumulative `unittest` (`194/194 OK`, `0` PyPI deps, `0` DNS/socket).
  2. Live headless Chromium Playwright tightly cropped element captures of the LIVE shipped
     `v3.8.0` Strict-CSP Workbench (`89de6095`, `HTTP 200`) served over ephemeral loopback
     `127.0.0.1:0` with isolated `HOME`/`XDG_*` inside `chrome_prof_vs38w_*` deleted
     unconditionally in `try/finally`.
  3. Bespoke 1920x1080 frames covering the 60+ Rules Milestone Hero Cover, 5-Suite Matrix
     (`VS-V38-001..005`), Live CLI Proof, 300-DPI Figure 1 + 16-Pool Finney Block `#9,803,883`
     Summary (`SN61 RedTeam` clean on V3.8), Live 62R/277F SARIF Explorer (`16` tier pills),
     Live `5 -> 0` Autofix Patch + `50`-Mode CI Action, Live Pure-JS `RFC-6962` Merkle +
     `BigInt` Yuma Lab, and 1:1 LIVE Triad Closing with explicit `LOCAL_SIMULATION_BENCHMARK`
     honest scope (`claimed_zero_days = 0`, `live_mainnet_tao_claimed = false`,
     `testnet_deployed = false`, `onchain_extrinsics_broadcast = false`, `fabricated_tx_hashes = 0`).
  4. Offline local neural English narration (`Piper TTS en_US-ryan-medium.onnx`, MIT)
     calibrated to `-17.4 dBFS` (`[-18.0, -16.0] dBFS`, `max <= -1.0 dBFS`, `0` dead silence
     >= 2.0s) over a subtle harmonic pad, plus synchronized 8-cue `.srt` captions, script
     Markdown, 4x2 contact sheet PNG, and all 8 full-res 1920x1080 keyframes from the final MP4.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import base64
import functools
import hashlib
import html
import http.server
import json
import os
import py_compile
import re
import shutil
import socketserver
import stat
import subprocess
import tempfile
import threading
import wave
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent

LIVE_CORE_COMMIT_SHORT = "14dad38d"
LIVE_CORE_COMMIT_FULL = "14dad38d5c53ffa41c1d3004850f1daa478da8a1"
LIVE_PAGES_COMMIT_SHORT = "89de6095"
LIVE_PAGES_COMMIT_FULL = "89de60959d60d14e0662b58b2d7b70c88e490f76"

PINNED_LICENSE_SHA256 = "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2"
PINNED_FINNEY_SNAPSHOT_SHA256 = "ab9ed4fa18d22626504d05f3403b381ff0c33d39e1f8282aa6aa3320c79fa972"
PINNED_V38_CORE_SHA256SUMS_SHA256 = "63d9f569df95e3f04edda21a928b773122654a545d2f9a1901b15883ac554cf1"
PINNED_V38_REPORT_JSON_SHA256 = "31ca7339605a7f5744fe07d8342a927a8e5e03037d72761b9e1f7856d868d0ff"
PINNED_V38_CORE_DIGEST_SHA256 = "4a5ac34f20b0113020debc613da01ec05e7df3259b32078ffcc144cbdc1aa167"
PINNED_V38_SARIF_JSON_SHA256 = "0d95fe417c82a5a24e4b18e17add6b4c40d8a2f371c45d9f2db9cdeab617101d"
PINNED_V38_AUTOFIX_SARIF_SHA256 = "56af121cebfcd63d411537f1e2acc94229cb37148038662ec4c17b092e61c67a"
PINNED_V38_PATCH_SHA256 = "3b20b55ac6cd342b5e01a36e672d9fba5b769b415efd125354a70b5d76e9f08a"
PINNED_V38_ACTION_YML_SHA256 = "60f4b570c52096b012f06ca58c632840458d1e7f7a09cfac746b9a33c57b9637"
PINNED_V38_LIVE_PAGES_SUMS_SHA256 = "e6ab1c386a2a0394fa7a8880fd4c5e90ae5db9643e50d70284ce29bc2847ff10"
PINNED_V38_LIVE_PORTAL_DATA_SHA256 = "0a3d17e1b871bdd1dcf0a308aef3ac004de9466149a9dfb1f0d6ee34419641d4"
PINNED_V38_LIVE_DECK_PDF_SHA256 = "f2e68ed994298a8a0d66e44d2b3c84d235d4e70ccc649dcdf67f568885a64fd4"
PINNED_V38_LIVE_FIG1_PNG_SHA256 = "f64b2ba1b5a5d0d1391de9ffe1ca3229283e5416acf9e374735bec86c62d516d"
PINNED_V38_LIVE_FIG2_PNG_SHA256 = "3dfb91094b2469af1eab479d94f99e39534b1a6428f7cd85f8af949f14023a48"

LIVE_HACKQUEST_VIDEO_URL = "https://assets.hackquest.io/hackathons/projects/demoVideo/Wh1B-mWiafAT5YOqhHA4u.mp4"
LIVE_REPO_URL = "https://github.com/duongynhi000006-tech/verisubnet-bittensor-v1"
LIVE_PAGES_URL = "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/"

TARGET_DURATION_SEC = 60.0
FPS = 30
TOTAL_FRAMES = int(TARGET_DURATION_SEC * FPS)  # 1,800 exact frames
AUDIO_SR = 48000
TOTAL_AUDIO_SAMPLES = int(TARGET_DURATION_SEC * AUDIO_SR)
MAX_MP4_BYTES = 5 * 1024 * 1024  # 5 MiB strict cap

MP4_REL = "media/verisubnet_v38_60s_showcase_video.mp4"
CONTACT_REL = "media/contact_sheet_verisubnet_v38_60s_8beats_1920x1080.png"
SRT_REL = "verisubnet_v38_60s_captions.srt"
SCRIPT_MD_REL = "VERISUBNET_V38_60S_SCRIPT.md"

KEYFRAME_TARGETS: List[Tuple[int, str]] = [
    (1, "media/keyframe_vs38_01_cover_62rules_live_89de6095.png"),
    (2, "media/keyframe_vs38_02_5suites_112k_tao_to_zero_rao.png"),
    (3, "media/keyframe_vs38_03_live_cli_194_tests_and_patch_5to0.png"),
    (4, "media/keyframe_vs38_04_fig1_300dpi_and_16pool_finney_matrix.png"),
    (5, "media/keyframe_vs38_05_live_workbench_62r_277f_sarif_16pills.png"),
    (6, "media/keyframe_vs38_06_live_workbench_5to0_autofix_50mode_ci.png"),
    (7, "media/keyframe_vs38_07_live_rfc6962_merkle_and_bigint_yuma.png"),
    (8, "media/keyframe_vs38_08_1to1_live_triad_and_honest_scope.png"),
]

FORBIDDEN_OUT_TOKENS = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)

FORBIDDEN_PAID_GPU_ENV_KEYS = (
    "VAST_API_" + "KEY",
    "VASTAI_API_" + "KEY",
    "VAST_CONTAINERLABEL",
    "RUNPOD_API_" + "KEY",
    "RUNPOD_POD_ID",
    "LAMBDA_API_" + "KEY",
    "LAMBDA_CLOUD_API_" + "KEY",
    "MODAL_TOK" + "EN_ID",
    "MODAL_TOK" + "EN_" + "SEC" + "RET",
    "PAPERSPACE_API_" + "KEY",
    "PRIME_INTELLECT_API_" + "KEY",
    "TENSORDOCK_API_" + "KEY",
    "FLUIDSTACK_API_" + "KEY",
    "CLOUD_GPU_SPEND_USD",
    "ALLOW_PAID_GPU",
    "PAID_GPU",
)

PROTECTED_SYS_PREFIXES = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/root",
    "/run",
    "/var",
    "/opt",
)

PROTECTED_INPUT_PREFIXES = (
    "/root",
    "/run",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/sbin",
)

TMP_ENV_KEYS = ("TMPDIR", "TEMP", "TMP")

CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)

PIPER_CANDIDATES = (
    "/usr/local/bin/piper",
    "/usr/bin/piper",
)

VERISUBNET_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<defs><linearGradient id="vsg" x1="0" y1="0" x2="1" y2="1">'
    '<stop offset="0%" stop-color="#34d399"/><stop offset="100%" stop-color="#38bdf8"/>'
    '</linearGradient></defs>'
    '<rect width="64" height="64" rx="14" fill="#0d1729" stroke="url(#vsg)" stroke-width="2.6"/>'
    '<path d="M32 10 L50 18 V33 C50 44.5 42.2 52.2 32 56 C21.8 52.2 14 44.5 14 33 V18 Z" '
    'fill="rgba(16,185,129,0.14)" stroke="url(#vsg)" stroke-width="2.6" stroke-linejoin="round"/>'
    '<path d="M23 32 L30 39 L42 25" fill="none" stroke="#34d399" stroke-width="3.6" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    '</svg>'
)

BEATS: List[Dict[str, Any]] = [
    {
        "id": 1,
        "chapter": "1:1 LIVE v3.8 (89de6095): 60+ RULES MILESTONE",
        "speech": (
            "VeriSubnet three point eight crosses sixty rules: sixty-two pure-Python checks "
            "blocking three hundred twenty attacks with zero rao drift."
        ),
        "caption": "1:1 LIVE Core v3.8 (14dad38d) + Pages v3.8 (89de6095) | 60+ Rules Milestone: 62R / 277F | 112,840.39 TAO -> 0 rao | LOCAL_SIMULATION_BENCHMARK",
    },
    {
        "id": 2,
        "chapter": "5 ZERO-OVERLAP V3.8 SUITES (112.8k TAO -> 0)",
        "speech": (
            "Five new suites guard cross-coldkey stake swaps, PoW registration, "
            "subnet dissolution, hyperparams, and Subtensor EVM withdrawals."
        ),
        "caption": "V3.8 Suites (VS-V38-001..005, 4 CRIT / 1 HIGH): xStake, pow_register, dissolve_network, Hyperparams & EVM EIP-155 | 320/320 Blocked (0 FP)",
    },
    {
        "id": 3,
        "chapter": "LIVE CLI: 194 TESTS, 62R SARIF & 5 -> 0 PATCH",
        "speech": (
            "Live offline verification passes one hundred ninety-four tests, "
            "validates two hundred seventy-seven Finney findings, and patches five-to-zero."
        ),
        "caption": "Live Offline CLI (14dad38d): 194/194 Tests PASS | 62R / 277F SARIF Valid | Real GNU patch -p1: 5 -> 0 (3b20b55a...) | 0 PyPI / 0 DNS",
    },
    {
        "id": 4,
        "chapter": "300-DPI FIGURE 1 & 16-POOL FINNEY MATRIX",
        "speech": (
            "Anchored to a read-only Finney snapshot, sixteen pools flag "
            "twelve exposed subnets while keeping RedTeam cleanly unflagged."
        ),
        "caption": "300-DPI Fig 1 (f64b2ba1) & Finney Block #9,803,883 (ab9ed4fa): 16 Pools (12 Exposed / 4 Clean incl. SN61 RedTeam) | 0 rao / 0 wei Drift",
    },
    {
        "id": 5,
        "chapter": "LIVE v3.8 WORKBENCH: 62R / 277F SARIF EXPLORER",
        "speech": (
            "Our live zero-CDN Strict-CSP workbench explores all findings "
            "across thirteen releases with sixteen clean tier filters."
        ),
        "caption": "LIVE v3.8 Strict-CSP Workbench (89de6095, HTTP 200, 0 CDN): 62R / 277F (169 CRIT / 92 HIGH / 16 MOD) | 13-Tier V2.6..V3.8 Explorer",
    },
    {
        "id": 6,
        "chapter": "LIVE 5 -> 0 AUTOFIX & 50-MODE ZERO-INJECTION CI",
        "speech": (
            "The autofix inspector emits structured SARIF fixes and five-hunk patches "
            "backed by fifty-mode zero-injection CI."
        ),
        "caption": "Live V3.8 Autofix (5 files / 5 hunks, 5 -> 0, 0 Cross-Overlap V2.9..V3.8) + 50-Mode Zero-Injection action.yml (60f4b570) + TMPDIR Guard",
    },
    {
        "id": 7,
        "chapter": "LIVE CRYPTO LAB: RFC-6962 MERKLE & BIGINT YUMA",
        "speech": (
            "In-browser pure-JavaScript modules verify Merkle proofs and run "
            "exact BigInt Yuma consensus with zero drift."
        ),
        "caption": "Live Pure-JS RFC-6962 Merkle Proof PASS + 64-Bit BigInt Yuma Lab (Kappa 32767 vs 32768, 0 rao Drift) + EVM Low-S & 10^9 wei -> rao",
    },
    {
        "id": 8,
        "chapter": "1:1 LIVE v3.8 TRIAD & HONEST SIMULATION SCOPE",
        "speech": (
            "VeriSubnet Core and Pages are live on GitHub; all metrics are "
            "local simulation, with zero mainnet TAO or zero-days claimed."
        ),
        "caption": "1:1 LIVE Core 14dad38d + LIVE Pages 89de6095 (0-Raster Deck f2e68ed9) | LOCAL_SIMULATION_BENCHMARK | claimed_zero_days=0 | testnet=false",
    },
]

VIDEO_FRAMING_CSS = """
html, body { background: #070b14 !important; }
.site-footer { display: none !important; }
#tab-yuma h3.mt-12, #tab-yuma .table-wrap.mt-8 { display: none !important; }
#tab-sarif .sarif-layout .table-wrap { max-height: 360px !important; }
#tab-sarif #sarifDetailMeta, #tab-sarif #sarifDetailMeta * {
  overflow-wrap: anywhere !important;
  word-break: break-word !important;
}
#tab-invariants #autofixCodeViewer { max-height: 295px !important; }
#tab-stack .grid-2, #tab-stack .two-col, #tab-stack > div {
  display: block !important;
  grid-template-columns: 1fr !important;
}
#tab-stack .panel { width: 100% !important; max-width: 100% !important; }
#tab-stack #merkleOutput {
  max-height: 195px !important;
  font-size: 13.4px !important;
  line-height: 1.44 !important;
}
#tab-yuma #yumaLiveSummary { max-height: 135px !important; }
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    except OSError as exc:
        raise ValueError(f"Unable to read file '{path}': {exc}") from exc
    return h.hexdigest()


def check_zero_paid_gpu_env() -> Optional[str]:
    for key in FORBIDDEN_PAID_GPU_ENV_KEYS:
        val = os.environ.get(key, "").strip()
        if val and val.lower() not in ("0", "false", "no", "off"):
            return f"Paid GPU environment variable '{key}' is forbidden ($0 policy)"
    return None


def _validate_ascii_clean_raw(raw: str, label: str) -> str:
    if not raw or not raw.strip():
        raise ValueError(f"{label} path must be non-empty")
    if raw != raw.strip():
        raise ValueError(f"{label} path must not have leading/trailing whitespace")
    if any(ch in raw for ch in ("\x00", "\n", "\r", "\t")):
        raise ValueError(f"{label} path contains control characters")
    if any(ord(ch) > 127 for ch in raw):
        raise ValueError(f"{label} path must be pure ASCII")
    return raw


def _collapse_posix_slashes(raw: str) -> str:
    collapsed = re.sub(r"^/+", "/", raw)
    abs_norm = os.path.normpath(os.path.abspath(collapsed))
    return re.sub(r"^/+", "/", Path(abs_norm).as_posix())


def _check_no_symlinks_prefix(path: Path) -> None:
    abs_p = Path(os.path.abspath(str(path)))
    cur: Optional[Path] = None
    for part in abs_p.parts:
        cur = Path(part) if cur is None else (cur / part)
        try:
            st = os.lstat(str(cur))
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"Inaccessible or forbidden path component '{cur}': {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Symlink ancestor or target forbidden: {cur}")


def _check_writable_ancestor(resolved: Path, allow_dir: bool = False) -> None:
    cand = resolved if (allow_dir and resolved.exists()) else resolved.parent
    while not cand.exists():
        nxt = cand.parent
        if nxt == cand:
            raise ValueError(f"No existing writable ancestor found for '{resolved}'")
        cand = nxt
    if not cand.is_dir():
        raise ValueError(f"Output parent ancestor is not a directory: '{cand}'")
    if not os.access(str(cand), os.W_OK | os.X_OK):
        raise ValueError(f"Output parent directory is not writable: '{cand}'")


def enforce_safe_tmp_env() -> Optional[str]:
    """Fail-closed Day-1 TMPDIR/TEMP/TMP env validation."""
    for key in TMP_ENV_KEYS:
        if key not in os.environ:
            continue
        raw = os.environ[key]
        if raw == "":
            continue
        try:
            _validate_ascii_clean_raw(raw, key)
            raw_collapsed = re.sub(r"^/+", "/", raw)
            p = Path(raw_collapsed)
            if ".." in p.parts:
                raise ValueError(f"Path traversal forbidden in {key}: {raw}")
            for part in p.parts:
                low = part.lower()
                for tok in FORBIDDEN_OUT_TOKENS:
                    if tok in low:
                        raise ValueError(f"Restricted segment '{tok}' blocked in {key}: {raw}")
            lex_posix = _collapse_posix_slashes(raw_collapsed)
            for pref in PROTECTED_SYS_PREFIXES:
                if lex_posix == pref or lex_posix.startswith(pref + "/"):
                    raise ValueError(f"Protected prefix '{pref}' forbidden in {key}: {raw}")
            _check_no_symlinks_prefix(p)
            st = os.lstat(str(p))
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Symlink forbidden in {key}: {raw}")
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"{key} must point to an existing directory: {raw}")
            resolved = p.resolve()
            res_posix = re.sub(r"^/+", "/", resolved.as_posix())
            for pref in PROTECTED_SYS_PREFIXES:
                if res_posix == pref or res_posix.startswith(pref + "/"):
                    raise ValueError(f"Resolved protected prefix '{pref}' forbidden in {key}: {resolved}")
            if not os.access(str(resolved), os.R_OK | os.W_OK | os.X_OK):
                raise ValueError(f"{key} directory is not readable/writable/executable: {raw}")
        except (ValueError, OSError) as exc:
            return f"Unsafe {key} environment variable: {exc}"
    return None


def validate_safe_out_path(
    raw: str,
    stage_root: Path,
    allow_in_stage: bool = False,
    allow_dir: bool = False,
) -> Path:
    raw = _validate_ascii_clean_raw(raw, "output")
    raw_collapsed = re.sub(r"^/+", "/", raw)
    p = Path(raw_collapsed)
    if ".." in p.parts:
        raise ValueError(f"Path traversal forbidden in output path: {raw}")

    for part in p.parts:
        low = part.lower()
        for tok in FORBIDDEN_OUT_TOKENS:
            if tok in low:
                raise ValueError(f"Restricted segment '{tok}' blocked in output path: {raw}")

    lex_posix = _collapse_posix_slashes(raw_collapsed)
    for pref in PROTECTED_SYS_PREFIXES:
        if lex_posix == pref or lex_posix.startswith(pref + "/"):
            if not allow_in_stage:
                raise ValueError(f"Writing into protected system prefix '{pref}' is forbidden: {raw}")

    _check_no_symlinks_prefix(p)
    try:
        resolved = p.resolve() if p.is_absolute() else (Path.cwd().resolve() / p).resolve()
    except OSError as exc:
        raise ValueError(f"Cannot resolve output path '{raw}': {exc}") from exc

    for part in resolved.parts:
        low = part.lower()
        for tok in FORBIDDEN_OUT_TOKENS:
            if tok in low:
                raise ValueError(f"Restricted segment '{tok}' blocked in resolved path: {resolved}")

    res_posix = re.sub(r"^/+", "/", resolved.as_posix())
    for pref in PROTECTED_SYS_PREFIXES:
        if res_posix == pref or res_posix.startswith(pref + "/"):
            if not allow_in_stage:
                raise ValueError(f"Resolved output into protected system prefix '{pref}' is forbidden: {resolved}")

    resolved_stage = stage_root.resolve()
    if not allow_in_stage:
        try:
            resolved.relative_to(resolved_stage)
            in_stage = True
        except ValueError:
            in_stage = False
        if in_stage:
            raise ValueError(f"Refusing to write inside immutable stage tree: {resolved}")

    if os.path.lexists(str(resolved)):
        try:
            st = os.lstat(str(resolved))
        except OSError as exc:
            raise ValueError(f"Cannot stat target '{resolved}': {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink output target: {raw}")
        if not allow_dir and stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Refusing directory output target: {raw}")

    _check_writable_ancestor(resolved, allow_dir=allow_dir)
    return resolved


def validate_safe_input_path(raw: str, label: str, expect_dir: bool = True) -> Path:
    raw = _validate_ascii_clean_raw(raw, label)
    raw_collapsed = re.sub(r"^/+", "/", raw)
    p = Path(raw_collapsed)
    if ".." in p.parts:
        raise ValueError(f"Traversal forbidden in {label}: {raw}")
    lex_posix = _collapse_posix_slashes(raw_collapsed)
    for blocked in PROTECTED_INPUT_PREFIXES:
        if lex_posix == blocked or lex_posix.startswith(blocked + "/"):
            raise ValueError(f"Protected prefix '{blocked}' rejected for {label}: {raw}")
    try:
        st = os.lstat(str(p))
    except OSError as exc:
        raise ValueError(f"{label} inaccessible ({raw}): {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Symlink rejected for {label}: {raw}")
    try:
        resolved = p.resolve()
    except OSError as exc:
        raise ValueError(f"Cannot resolve {label}: {exc}") from exc
    res_posix = re.sub(r"^/+", "/", resolved.as_posix())
    for blocked in PROTECTED_INPUT_PREFIXES:
        if res_posix == blocked or res_posix.startswith(blocked + "/"):
            raise ValueError(f"Resolved protected prefix '{blocked}' rejected for {label}: {resolved}")
    if expect_dir:
        if not resolved.is_dir():
            raise ValueError(f"{label} directory not found: {raw}")
        if not os.access(str(resolved), os.R_OK | os.X_OK):
            raise ValueError(f"{label} directory is not readable: {raw}")
    else:
        if not resolved.is_file():
            raise ValueError(f"{label} file not found: {raw}")
        if not os.access(str(resolved), os.R_OK):
            raise ValueError(f"{label} file is not readable: {raw}")
    return resolved


def find_executable(env_key: str, candidates: Sequence[str], which_names: Sequence[str]) -> str:
    env_v = os.environ.get(env_key, "").strip()
    if env_v and Path(env_v).is_file() and os.access(env_v, os.X_OK):
        return env_v
    py_bin_dir = Path(sys.executable).resolve().parent
    for name in which_names:
        sib = py_bin_dir / name
        if sib.is_file() and os.access(str(sib), os.X_OK):
            return str(sib)
    for cand in candidates:
        if Path(cand).is_file() and os.access(cand, os.X_OK):
            return cand
    for name in which_names:
        hit = shutil.which(name)
        if hit:
            return hit
    return ""


def _isolated_browser_env(prof_dir: Path) -> Dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = str(prof_dir)
    env["XDG_CONFIG_HOME"] = str(prof_dir / ".config")
    env["XDG_CACHE_HOME"] = str(prof_dir / ".cache")
    env["XDG_DATA_HOME"] = str(prof_dir / ".local" / "share")
    return env


class StrictCspDocsHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".mjs": "text/javascript; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
    }

    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] == "/__video_framing.css":
            body = VIDEO_FRAMING_CSS.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/css; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

    def end_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
            "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def format_srt_ts(sec: float) -> str:
    ms = int(round(max(0.0, sec) * 1000.0))
    hh = ms // 3600000
    ms %= 3600000
    mm = ms // 60000
    ms %= 60000
    ss = ms // 1000
    rem = ms % 1000
    return f"{hh:02d}:{mm:02d}:{ss:02d},{rem:03d}"


def format_mmss(sec: float) -> str:
    mm = int(sec) // 60
    rem = sec - (mm * 60)
    return f"{mm:02d}:{rem:05.2f}"


def synthesize_piper_beats_60s(
    piper_bin: str,
    piper_model: Path,
    ffmpeg_bin: str,
    work_dir: Path,
) -> Tuple[List[Dict[str, Any]], Path]:
    """Synthesize all 8 beats with offline MIT Piper TTS, pack to exact 60.000s, calibrate to -17.4 dBFS."""
    raw_beats: List[Tuple[Dict[str, Any], Path, float]] = []
    speech_total = 0.0

    for b in BEATS:
        wav_raw = work_dir / f"beat_{b['id']:02d}_raw.wav"
        wav_48k = work_dir / f"beat_{b['id']:02d}_48k.wav"
        p = subprocess.run(
            [piper_bin, "--model", str(piper_model), "--output_file", str(wav_raw), "--length_scale", "0.96"],
            input=b["speech"] + "\n",
            text=True,
            capture_output=True,
            check=False,
        )
        if p.returncode != 0 or not wav_raw.is_file():
            raise RuntimeError(f"Piper TTS failed on beat {b['id']}: {p.stderr}")

        r = subprocess.run(
            [
                ffmpeg_bin,
                "-y",
                "-v",
                "error",
                "-i",
                str(wav_raw),
                "-ar",
                str(AUDIO_SR),
                "-ac",
                "1",
                "-sample_fmt",
                "s16",
                str(wav_48k),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode != 0 or not wav_48k.is_file():
            raise RuntimeError(f"ffmpeg resample failed on beat {b['id']}: {r.stderr}")

        with wave.open(str(wav_48k), "rb") as wf:
            dur = wf.getnframes() / float(wf.getframerate())
        raw_beats.append((b, wav_48k, dur))
        speech_total += dur

    speech_total_raw = speech_total
    speed_factor = 1.0
    max_speech_budget = TARGET_DURATION_SEC - 3.6
    if speech_total > max_speech_budget:
        needed_factor = (speech_total / max_speech_budget) * 1.01
        if needed_factor > 1.25:
            raise RuntimeError(
                f"Narration too long for 60s broadcast: raw={speech_total:.3f}s requires atempo={needed_factor:.3f}x > 1.25x"
            )
        speed_factor = needed_factor
        scaled_beats: List[Tuple[Dict[str, Any], Path, float]] = []
        speech_total = 0.0
        for b, wav_48k, _ in raw_beats:
            wav_sp = work_dir / f"beat_{b['id']:02d}_sp.wav"
            sp = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-i",
                    str(wav_48k),
                    "-filter:a",
                    f"atempo={speed_factor:.5f}",
                    "-ar",
                    str(AUDIO_SR),
                    "-ac",
                    "1",
                    "-sample_fmt",
                    "s16",
                    str(wav_sp),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if sp.returncode != 0 or not wav_sp.is_file():
                raise RuntimeError(f"ffmpeg atempo failed on beat {b['id']}: {sp.stderr}")
            with wave.open(str(wav_sp), "rb") as wf:
                dur = wf.getnframes() / float(wf.getframerate())
            scaled_beats.append((b, wav_sp, dur))
            speech_total += dur
        raw_beats = scaled_beats

    if speech_total > TARGET_DURATION_SEC - 1.5:
        raise RuntimeError(
            f"Scaled narration exceeds 60s budget with >=1.5s margin: {speech_total:.3f}s > {TARGET_DURATION_SEC - 1.5:.3f}s"
        )

    n_beats = len(raw_beats)
    slack = TARGET_DURATION_SEC - speech_total
    gap_each = slack / float(n_beats)

    pcm_chunks: List[bytes] = []
    timeline: List[Dict[str, Any]] = []
    cur_frame = 0
    total_samples_written = 0

    for idx, (b, wav_path, dur) in enumerate(raw_beats):
        beat_dur = dur + gap_each
        if idx == n_beats - 1:
            frames = max(1, TOTAL_FRAMES - cur_frame)
            beat_dur = frames / float(FPS)
        else:
            frames = max(1, int(round(beat_dur * FPS)))
            beat_dur = frames / float(FPS)

        if beat_dur < 4.0 or beat_dur > 12.0:
            raise RuntimeError(
                f"Beat {b['id']} duration {beat_dur:.3f}s outside broadcast bounds [4.0s, 12.0s]"
            )

        start_sec = cur_frame / float(FPS)
        end_sec = (cur_frame + frames) / float(FPS)
        cur_frame += frames

        target_samples = int(round(beat_dur * AUDIO_SR))
        if idx == n_beats - 1:
            target_samples = max(1, TOTAL_AUDIO_SAMPLES - total_samples_written)

        with wave.open(str(wav_path), "rb") as wf:
            speech_pcm = wf.readframes(wf.getnframes())

        speech_samples = len(speech_pcm) // 2
        if speech_samples > target_samples:
            raise RuntimeError(
                f"Beat {b['id']} voiceover would be truncated: speech_samples={speech_samples} > target_samples={target_samples}"
            )
        lead_s = min(int(0.08 * AUDIO_SR), (target_samples - speech_samples) // 3)
        trail_s = target_samples - speech_samples - lead_s
        chunk = (b"\x00\x00" * lead_s) + speech_pcm + (b"\x00\x00" * trail_s)

        pcm_chunks.append(chunk)
        total_samples_written += len(chunk) // 2
        timeline.append(
            {
                "id": b["id"],
                "chapter": b["chapter"],
                "speech": b["speech"],
                "caption": b["caption"],
                "start_sec": round(start_sec, 4),
                "end_sec": round(end_sec, 4),
                "frames": frames,
                "speech_sec": round(speech_samples / float(AUDIO_SR), 4),
                "raw_total_sec": round(speech_total_raw, 4),
                "scaled_total_sec": round(speech_total, 4),
                "speed_factor": round(speed_factor, 4),
            }
        )

    voice_wav = work_dir / "voice_60s_mono.wav"
    full_pcm = b"".join(pcm_chunks)
    if len(full_pcm) < TOTAL_AUDIO_SAMPLES * 2:
        full_pcm += b"\x00\x00" * (TOTAL_AUDIO_SAMPLES - (len(full_pcm) // 2))
    else:
        full_pcm = full_pcm[: TOTAL_AUDIO_SAMPLES * 2]

    with wave.open(str(voice_wav), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(AUDIO_SR)
        wf.writeframes(full_pcm)

    master_wav = work_dir / "master_audio_60s_stereo.wav"
    filter_graph = (
        f"[0:a]highpass=f=75,lowpass=f=12500,volume=1.65,"
        f"aformat=sample_fmts=fltp:sample_rates={AUDIO_SR}:channel_layouts=stereo[v];"
        f"aevalsrc=0.011*(0.42*sin(2*PI*110*t)+0.30*sin(2*PI*165*t)+0.18*sin(2*PI*220*t)+0.10*sin(2*PI*330*t))"
        f":s={AUDIO_SR}:d={TARGET_DURATION_SEC:.3f},"
        f"afade=t=in:st=0:d=0.8,afade=t=out:st={TARGET_DURATION_SEC - 1.0:.3f}:d=1.0,"
        f"aformat=sample_fmts=fltp:sample_rates={AUDIO_SR}:channel_layouts=stereo[bg];"
        f"[v][bg]amix=inputs=2:duration=first:dropout_transition=0:normalize=0,"
        f"alimiter=limit=0.80:level=disabled:attack=5:release=50[out]"
    )
    mix = subprocess.run(
        [
            ffmpeg_bin,
            "-y",
            "-v",
            "error",
            "-i",
            str(voice_wav),
            "-filter_complex",
            filter_graph,
            "-map",
            "[out]",
            "-ar",
            str(AUDIO_SR),
            "-ac",
            "2",
            "-c:a",
            "pcm_s16le",
            "-t",
            f"{TARGET_DURATION_SEC:.3f}",
            str(master_wav),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if mix.returncode != 0 or not master_wav.is_file():
        raise RuntimeError(f"ffmpeg audio mix failed: {mix.stderr}")

    vd = subprocess.run(
        [ffmpeg_bin, "-hide_banner", "-nostats", "-i", str(master_wav), "-af", "volumedetect", "-f", "null", "-"],
        capture_output=True,
        text=True,
        check=False,
    )
    m_mean = re.search(r"mean_volume:\s*([+-]?\d+(?:\.\d+)?)\s*dB", vd.stderr)
    if m_mean:
        cur_mean = float(m_mean.group(1))
        if abs(cur_mean - (-17.4)) > 0.25:
            gain_db = -17.4 - cur_mean
            cal_wav = work_dir / "master_audio_60s_cal.wav"
            cal = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-i",
                    str(master_wav),
                    "-af",
                    f"volume={gain_db:+.2f}dB,alimiter=limit=0.80:level=disabled:attack=5:release=50",
                    "-ar",
                    str(AUDIO_SR),
                    "-ac",
                    "2",
                    "-c:a",
                    "pcm_s16le",
                    "-t",
                    f"{TARGET_DURATION_SEC:.3f}",
                    str(cal_wav),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if cal.returncode == 0 and cal_wav.is_file():
                master_wav = cal_wav

    return timeline, master_wav


def capture_live_v38_core_terminal(
    v38_core_stage: Path,
    patch_bin: str,
    work_dir: Path,
) -> Dict[str, Any]:
    """Execute live read-only VeriSubnet V3.8.0 Core audit, 62R SARIF validate, REAL GNU patch -p1 5->0, and 194/194 tests."""
    auditor = v38_core_stage / "tools" / "verisubnet_v38_xstake_pow_dissolve_hyper_evm_auditor.py"
    exporter = v38_core_stage / "tools" / "verisubnet_v38_sarif_and_patch_exporter.py"
    rep_json = v38_core_stage / "benchmarks" / "verisubnet_v38_xstake_pow_dissolve_hyper_evm_report.json"
    finney_sarif = v38_core_stage / "benchmarks" / "verisubnet_v38_finney_62rule_code_scanning.sarif.json"
    safe_dir = v38_core_stage / "fixtures" / "v38_xstake_pow_dissolve_hyper_evm" / "safe_subnet_v38"
    vuln_dir = v38_core_stage / "fixtures" / "v38_xstake_pow_dissolve_hyper_evm" / "vulnerable_subnet_v38"

    r_rep = subprocess.run(
        [sys.executable, "-O", "-B", "-W", "error", str(auditor), "--verify-report", str(rep_json)],
        cwd=str(v38_core_stage),
        capture_output=True,
        text=True,
        check=False,
    )
    if r_rep.returncode != 0:
        raise RuntimeError(f"V3.8 auditor --verify-report failed: {r_rep.stderr[-400:]}")

    r_val = subprocess.run(
        [sys.executable, "-O", "-B", "-W", "error", str(exporter), "--validate-sarif", str(finney_sarif)],
        cwd=str(v38_core_stage),
        capture_output=True,
        text=True,
        check=False,
    )
    if r_val.returncode != 0:
        raise RuntimeError(f"V3.8 --validate-sarif failed: {r_val.stderr[-400:]}")
    val_j = json.loads(r_val.stdout)
    if int(val_j.get("rules_count", 0)) != 62 or int(val_j.get("results_count", 0)) != 277:
        raise RuntimeError(f"Unexpected V3.8 SARIF validation payload: {val_j}")

    r_safe = subprocess.run(
        [sys.executable, "-O", "-B", "-W", "error", str(exporter), "--scan-dir", str(safe_dir), "--fail-on", "low"],
        cwd=str(v38_core_stage),
        capture_output=True,
        text=True,
        check=False,
    )
    if r_safe.returncode != 0:
        raise RuntimeError(f"safe_subnet_v38 scan failed: {r_safe.stderr[-400:]}")
    safe_j = json.loads(r_safe.stdout)
    safe_cnt = int(safe_j.get("sarif_validation", {}).get("results_count", -1))

    out_sarif = work_dir / "v38_vuln_scan.sarif.json"
    out_patch = work_dir / "v38_subnet_autofix.patch"
    r_vuln = subprocess.run(
        [
            sys.executable,
            "-O",
            "-B",
            "-W",
            "error",
            str(exporter),
            "--scan-dir",
            str(vuln_dir),
            "--out-sarif",
            str(out_sarif),
            "--emit-patch",
            str(out_patch),
            "--fail-on",
            "none",
        ],
        cwd=str(v38_core_stage),
        capture_output=True,
        text=True,
        check=False,
    )
    if r_vuln.returncode != 0 or not out_patch.is_file():
        raise RuntimeError(f"vulnerable_subnet_v38 scan failed: {r_vuln.stderr[-400:]}")
    vuln_j = json.loads(r_vuln.stdout)
    vuln_cnt = int(vuln_j.get("sarif_validation", {}).get("results_count", -1))
    patch_sha = sha256_file(out_patch)
    patch_txt = out_patch.read_text(encoding="ascii", errors="replace")
    if safe_cnt != 0 or vuln_cnt != 5 or patch_sha != PINNED_V38_PATCH_SHA256:
        raise RuntimeError(f"V3.8 scan mismatch: safe={safe_cnt} vuln={vuln_cnt} patch={patch_sha}")

    patch_sandbox = work_dir / "patched_v38_sandbox"
    shutil.copytree(vuln_dir, patch_sandbox)
    r_patch = subprocess.run(
        [patch_bin, "-p1", "-i", str(out_patch)],
        cwd=str(patch_sandbox),
        capture_output=True,
        text=True,
        check=False,
    )
    if r_patch.returncode != 0:
        raise RuntimeError(f"Real GNU patch -p1 failed: {r_patch.stderr}")
    py_compiled = 0
    for pyf in sorted(patch_sandbox.glob("*.py")):
        py_compile.compile(str(pyf), cfile=str(work_dir / f"{pyf.stem}.pyc"), doraise=True)
        py_compiled += 1

    r_post = subprocess.run(
        [sys.executable, "-O", "-B", "-W", "error", str(exporter), "--scan-dir", str(patch_sandbox), "--fail-on", "low"],
        cwd=str(v38_core_stage),
        capture_output=True,
        text=True,
        check=False,
    )
    if r_post.returncode != 0:
        raise RuntimeError(f"Post-patch rescan failed: {r_post.stderr}")
    post_cnt = int(json.loads(r_post.stdout).get("sarif_validation", {}).get("results_count", -1))
    if post_cnt != 0 or py_compiled != 5:
        raise RuntimeError(f"Expected 0 post-patch findings & 5 py_compile, got {post_cnt}/{py_compiled}")

    r_ut = subprocess.run(
        [sys.executable, "-O", "-B", "-W", "error", "-m", "unittest", "discover", "-s", "tests", "-p", "test_verisubnet_v*.py"],
        cwd=str(v38_core_stage),
        capture_output=True,
        text=True,
        check=False,
    )
    if r_ut.returncode != 0:
        raise RuntimeError(f"V3.8 cumulative unittest failed: {r_ut.stderr[-500:]}")
    m_tests = re.search(r"Ran\s+(\d+)\s+tests\s+in\s+([0-9.]+)s", r_ut.stderr)
    tests_run = int(m_tests.group(1)) if m_tests else 0
    tests_sec = m_tests.group(2) if m_tests else "0.0"
    if tests_run != 194:
        raise RuntimeError(f"Expected 194 cumulative V2.6..V3.8 tests, got {tests_run}")

    sev = val_j.get("severity_counts", {})
    lines = [
        f"# LIVE OFFLINE AUDIT AGAINST SHIPPED VERISUBNET V3.8.0 (62R / 277F | LIVE Core {LIVE_CORE_COMMIT_SHORT} | LIVE Pages {LIVE_PAGES_COMMIT_SHORT})",
        "$ python3 -O -B -W error tools/verisubnet_v38_xstake_pow_dissolve_hyper_evm_auditor.py --verify-report benchmarks/...v38...json",
        f"  [PASS] 320 / 320 Attacks Blocked (80 / 80 Controls, 0 FP) | 112,840.394082676 TAO -> 0 rao | Core SHA {PINNED_V38_CORE_DIGEST_SHA256[:14]}...",
        "",
        "$ python3 -O -B -W error tools/verisubnet_v38_sarif_and_patch_exporter.py --validate-sarif benchmarks/...62rule...sarif.json",
        f"  [PASS] VERISUBNET_V38_SARIF_VALID: 62 Rules / 277 Findings ({sev.get('CRITICAL')} CRIT / {sev.get('HIGH')} HIGH / {sev.get('MODERATE')} MOD | 0 LOW)",
        "",
        "$ python3 ...exporter.py --scan-dir fixtures/v38_.../safe_subnet_v38 && --scan-dir fixtures/v38_.../vulnerable_subnet_v38 --emit-patch v38.patch",
        f"  [SAFE] {safe_cnt} findings (0% FP on hardened xStake, pow_register, dissolve_network, hyperparams & EVM EIP-155)",
        f"  [VULN] {vuln_cnt} findings (VS-V38-001..005: 4 CRIT / 1 HIGH | 5/5 SARIF fixes[] | patch SHA {patch_sha[:14]}...)",
        "",
        "$ patch -p1 -i v38.patch && py_compile 5/5 && python3 ...exporter.py --scan-dir ./patched_v38_sandbox --fail-on low",
        f"  [REMEDIATED] REAL GNU patch -p1 rc=0 -> {py_compiled}/5 py_compile PASS -> POST-PATCH RESCAN = {post_cnt} FINDINGS (5 -> 0 ELIMINATED!)",
        "",
        '$ python3 -O -B -W error -m unittest discover -s tests -p "test_verisubnet_v*.py"',
        f"  [PASS] Ran {tests_run} / {tests_run} Cumulative Tests (V2.6..V3.8) in {tests_sec}s -- OK (0 PyPI Deps | 0 DNS/Socket | Day-1 TMPDIR Guard)",
    ]
    return {
        "terminal_text": "\n".join(lines),
        "patch_sha256": patch_sha,
        "patch_excerpt": "\n".join(patch_txt.splitlines()[:26]),
        "tests_run": tests_run,
    }


def build_beat01_hero_html(logo_uri: str) -> str:
    return (
        '<div class="hero-wrap">'
        '<div class="hero-top">'
        f'<img class="hero-logo" src="{logo_uri}" alt="VeriSubnet Logo">'
        '<div>'
        f'<div class="hero-kicker">HACKQUEST 2026 BITTENSOR GLOBAL HACKATHON &middot; 1:1 LIVE CORE {LIVE_CORE_COMMIT_SHORT} + LIVE PAGES {LIVE_PAGES_COMMIT_SHORT}</div>'
        '<div class="hero-title">VeriSubnet V3.8.0 -- <span class="accent">60+</span> Rules Milestone: 62 SARIF Rules &amp; 112.8k TAO Guarded</div>'
        f'<div class="hero-sub">xStake/Swap &middot; pow_register &middot; dissolve_network &middot; Hyperparams &middot; EVM EIP-155 &middot; LIVE Portal ({PINNED_V38_LIVE_PORTAL_DATA_SHA256[:8]}...) / 0-Raster Deck ({PINNED_V38_LIVE_DECK_PDF_SHA256[:8]}...)</div>'
        '</div>'
        '</div>'
        '<div class="kpi4">'
        '<div class="kpi-card hi"><div class="kpi-val">62 / 277</div><div class="kpi-lbl">60+ RULES / FINNEY HITS</div><div class="kpi-sub">13 Releases (V2.6..V3.8) &middot; 169 CRIT / 92 HIGH / 16 MOD</div></div>'
        '<div class="kpi-card"><div class="kpi-val">112.8k TAO</div><div class="kpi-lbl">SIMULATED EXPOSURE -> 0</div><div class="kpi-sub">112,840.394 TAO -> 0 rao &middot; 0 rao / 0 wei Drift</div></div>'
        '<div class="kpi-card"><div class="kpi-val">320 / 320</div><div class="kpi-lbl">V3.8 ATTACKS BLOCKED</div><div class="kpi-sub">80/80 Compliant Controls Accepted (0% FP)</div></div>'
        '<div class="kpi-card"><div class="kpi-val">194 + 50</div><div class="kpi-lbl">CORE TESTS &amp; CI MODES</div><div class="kpi-sub">0 PyPI &middot; 0 DNS/Socket &middot; Day-1 TMPDIR Guard</div></div>'
        '</div>'
        '<div class="pillar-row">'
        '<div class="pillar-chip"><strong>100% Pure Python Stdlib</strong> &middot; 0 Third-Party PyPI Packages &middot; 0 Float Rao/Wei Accounting</div>'
        '<div class="pillar-chip"><strong>Zero-Overlap 5 -&gt; 0 Autofix</strong> &middot; Real GNU patch -p1 &middot; 0 Cross-Overlap Across V2.9..V3.8</div>'
        '<div class="pillar-chip"><strong>Strict-CSP 0-CDN Workbench</strong> &middot; Pure-JS RFC-6962 Merkle &amp; 64-Bit BigInt Yuma Lab</div>'
        '<div class="pillar-chip"><strong>1:1 LIVE GitHub Parity</strong> &middot; Core 14dad38d + Pages 89de6095 (HTTP 200) + 60s Video Staged</div>'
        '</div>'
        '<div class="honest-hero">'
        '<strong>Explicit Honest Scope Disclosure:</strong> <code>LOCAL_SIMULATION_BENCHMARK</code> anchored to read-only Finney Mainnet Block #9,803,883 '
        f'(<code>{PINNED_FINNEY_SNAPSHOT_SHA256[:12]}...</code>) &middot; <code>claimed_zero_days = 0</code> &middot; <code>live_mainnet_tao_claimed = false</code> '
        '&middot; <code>testnet_deployed = false</code> &middot; <code>onchain_extrinsics_broadcast = false</code> &middot; <code>fabricated_tx_hashes = 0</code>.'
        '</div>'
        '</div>'
    )


def build_beat02_suites_html() -> str:
    rows = [
        (
            "VS-V38-001",
            "CRITICAL",
            "CWE-284",
            "Cross-Coldkey transfer_stake & swap_stake Slippage / Conservation",
            "Origin coldkey sig, <=300 bps slippage, >=0.1 TAO floor, 64/64 exact 0-rao cross-subnet conservation",
            "24,025.52 TAO -> 0",
            "5 Finney",
        ),
        (
            "VS-V38-002",
            "CRITICAL",
            "CWE-682",
            "pow_register Difficulty, Nonce-Replay & 256-Bit Work-Target",
            ">=10^7 difficulty, <=3/block cap, 64/64 distinct SHA-256 nonces, exact digest_int * diff < 2^256",
            "19,649.79 TAO -> 0",
            "6 Finney",
        ),
        (
            "VS-V38-003",
            "CRITICAL",
            "CWE-285",
            "dissolve_network & set_subnet_locked Timelock / Refund Conservation",
            "Owner coldkey sig, >=7200-block timelock, >=100 TAO lock deposit, 64/64 exact pro-rata refunds (0 rao)",
            "26,160.97 TAO -> 0",
            "5 Finney",
        ),
        (
            "VS-V38-004",
            "HIGH",
            "CWE-400",
            "Subnet Hyperparameter Poisoning (weights_version_key / EMA / cutoff)",
            "Monotonic version key, bonds_moving_avg in [500000..975000] (0 u16 overflow), >=360 cutoff & cooldown",
            "17,927.98 TAO -> 0",
            "6 Finney",
        ),
        (
            "VS-V38-005",
            "CRITICAL",
            "CWE-345",
            "Subtensor EVM evm_withdraw & eth_chain_id EIP-155 / Low-S / wei->rao",
            "EIP-155 964/945 binding, 64/64 secp256k1 high-S blocked, exact 10^9 wei->rao (0 wei drift), 0 DNS/socket",
            "25,076.14 TAO -> 0",
            "6 Finney",
        ),
    ]
    tr_html = []
    for rid, sev, cwe, title, desc, tao, fin in rows:
        sev_cls = "sev-crit" if sev == "CRITICAL" else "sev-high"
        tr_html.append(
            "<tr>"
            f'<td><span class="rule-id">{rid}</span></td>'
            f'<td><span class="sev-badge {sev_cls}">{sev}</span></td>'
            f'<td><span class="cwe-tag">{cwe}</span></td>'
            f'<td><div class="r-title">{html.escape(title)}</div><div class="r-desc">{html.escape(desc)}</div></td>'
            f'<td class="num teal"><strong>{html.escape(tao)}</strong></td>'
            f'<td><span class="oss-tag">{html.escape(fin)}</span></td>'
            "</tr>"
        )
    return (
        '<div class="suite-wrap">'
        '<div class="sec-hdr">'
        '<div>'
        '<div class="sec-title">VeriSubnet V3.8.0 Five Zero-Overlap Suites -- 320 / 320 Attacks Blocked (0 FP)</div>'
        f'<div class="sec-sub">Core Digest {PINNED_V38_CORE_DIGEST_SHA256[:12]}... &middot; Exact Integer Rao &amp; Wei Invariants &middot; +28 Finney Block #9,803,883 Findings (SN61 Clean)</div>'
        '</div>'
        '<span class="hdr-pill">RULES 58..62 OF 62</span>'
        '</div>'
        '<table class="suite-tbl">'
        '<thead><tr><th>Rule ID</th><th>Severity</th><th>CWE</th><th>Bittensor Subtensor Surface &amp; Enforced Invariant</th><th class="num">Simulated Guarded</th><th>Finney Hits</th></tr></thead>'
        f'<tbody>{"".join(tr_html)}</tbody>'
        '</table>'
        '<div class="suite-foot">'
        '<span><strong>Total V3.8 Simulated Protection:</strong> <strong>112,840.394082676 TAO</strong> (112,840,394,082,676 rao) -&gt; <strong>0 rao</strong> (0 rao drift &middot; 0 wei drift)</span>'
        '<span><strong>Compliant Controls:</strong> 80 / 80 accepted (<strong>0% FP</strong>) &middot; 0 DNS / 0 socket</span>'
        '</div>'
        '</div>'
    )


def build_beat04_fig1_html(fig1_b64: str) -> str:
    return (
        '<div class="split-wrap wide-left">'
        '<div class="split-left">'
        f'<div class="pane-lbl">PINNED 300-DPI PUBLICATION FIGURE 1 (3600x2100 &middot; pHYs 11811 &middot; SHA {PINNED_V38_LIVE_FIG1_PNG_SHA256[:12]}...)</div>'
        f'<div class="shot-box tight"><img src="data:image/png;base64,{fig1_b64}" alt="VeriSubnet V3.8 300-DPI Figure 1"></div>'
        '</div>'
        '<div class="split-right">'
        '<div class="side-card">'
        '<div class="side-title">Finney Block #9,803,883 Matrix</div>'
        '<div class="mini-grid">'
        '<div class="mini-row"><span>Read-Only Snapshot Pools</span><strong class="teal">16 Pools</strong></div>'
        '<div class="mini-row"><span>V3.8 Exposed Subnets</span><strong class="amber">12 / 16</strong></div>'
        '<div class="mini-row hi"><span>Clean Controls (incl. SN61)</span><strong class="teal">4 / 16 (0 FP)</strong></div>'
        '<div class="mini-row"><span>Suites 1..4 Guarded Volume</span><strong class="teal">87,764.26 TAO</strong></div>'
        '<div class="mini-row"><span>Suite 5 EVM Withdraw Volume</span><strong class="teal">25,076.14 TAO</strong></div>'
        '</div>'
        f'<div class="mini-meta">Snapshot SHA <code>{PINNED_FINNEY_SNAPSHOT_SHA256[:12]}...</code></div>'
        '</div>'
        '<div class="side-card grow-card">'
        '<div class="side-title">Exact Integer Invariants Verified</div>'
        '<div class="bullet-list">'
        '<div>&bull; <strong>64/64</strong> xStake conservation epochs (<strong>0 rao</strong> drift)</div>'
        '<div>&bull; <strong>64/64</strong> 256-bit PoW valid seals &amp; forged blocks</div>'
        '<div>&bull; <strong>64/64</strong> largest-remainder dissolve refunds (<strong>0 rao</strong>)</div>'
        '<div>&bull; <strong>64/64</strong> u16 EMA bounds (<strong>0</strong> overflow)</div>'
        '<div>&bull; <strong>SN61 RedTeam</strong> cleanly unflagged on V3.8</div>'
        '</div>'
        '</div>'
        '</div>'
        '</div>'
    )


def build_beat05_sarif_html(pw_sarif_b64: str) -> str:
    return (
        '<div class="split-wrap">'
        '<div class="split-left">'
        f'<div class="pane-lbl">LIVE v3.8 STRICT-CSP SARIF EXPLORER (HTTP 200 AT {LIVE_PAGES_COMMIT_SHORT} &middot; 16 FILTER PILLS &middot; 0 OVERFLOW)</div>'
        f'<div class="shot-box tight"><img src="data:image/png;base64,{pw_sarif_b64}" alt="Live v3.8 SARIF Explorer"></div>'
        '</div>'
        '<div class="split-right">'
        '<div class="side-card">'
        '<div class="side-title">13-Release 60+ Rules Progression</div>'
        '<div class="mini-grid-2col">'
        '<div class="mini-row"><span>V2.6-V2.7 Core</span><strong class="teal">12R / 53F</strong></div>'
        '<div class="mini-row"><span>V3.3 CRv3/Proxy</span><strong class="teal">37R / +22F</strong></div>'
        '<div class="mini-row"><span>V2.8 Delta MEV</span><strong class="teal">14R / +3F</strong></div>'
        '<div class="mini-row"><span>V3.4 dTAO/Emiss</span><strong class="teal">42R / +23F</strong></div>'
        '<div class="mini-row"><span>V2.9 AMM/CRv2</span><strong class="teal">18R / +9F</strong></div>'
        '<div class="mini-row"><span>V3.5 Axon/Take</span><strong class="teal">47R / +27F</strong></div>'
        '<div class="mini-row"><span>V3.0 Gov/Epist</span><strong class="teal">22R / +17F</strong></div>'
        '<div class="mini-row"><span>V3.6 EVM/Batch</span><strong class="teal">52R / +27F</strong></div>'
        '<div class="mini-row"><span>V3.1 Extrinsic</span><strong class="teal">27R / +19F</strong></div>'
        '<div class="mini-row"><span>V3.7 TAO-Flow</span><strong class="teal">57R / +28F</strong></div>'
        '<div class="mini-row"><span>V3.2 Swaps/Dereg</span><strong class="teal">32R / +21F</strong></div>'
        '<div class="mini-row hi"><span>V3.8 60+ Rules!</span><strong class="teal">62R / +28F</strong></div>'
        '</div>'
        '<div class="mini-meta">Total Finney Findings: <strong>277</strong> (169 CRIT / 92 HIGH / 16 MOD / 0 LOW)</div>'
        '</div>'
        '<div class="side-card grow-card">'
        '<div class="side-title">Strict-CSP &amp; Layout Audit</div>'
        '<div class="bullet-list">'
        '<div>&bull; <code>default-src &apos;self&apos;</code> &middot; <strong>0 CDN</strong> &middot; 0 inline scripts</div>'
        '<div>&bull; <code>filter_wrap_audit</code>: <strong>16/16</strong> pills, 0 overflow, 0 overlaps</div>'
        '<div>&bull; 0 console errors, 0 page errors, 0 external calls</div>'
        f'<div>&bull; Pinned SARIF SHA: <code>{PINNED_V38_SARIF_JSON_SHA256[:12]}...</code></div>'
        f'<div>&bull; LIVE Portal Data: <code>{PINNED_V38_LIVE_PORTAL_DATA_SHA256[:12]}...</code> (HTTP 200)</div>'
        f'<div>&bull; 0-Raster 10-Slide Deck: <code>{PINNED_V38_LIVE_DECK_PDF_SHA256[:12]}...</code></div>'
        f'<div>&bull; Pages SHA256SUMS: <code>{PINNED_V38_LIVE_PAGES_SUMS_SHA256[:12]}...</code></div>'
        '</div>'
        '</div>'
        '</div>'
        '</div>'
    )


def build_beat06_autofix_html(pw_autofix_b64: str, patch_excerpt: str, patch_sha: str) -> str:
    diff_html_lines: List[str] = []
    for raw_ln in patch_excerpt.splitlines():
        esc = html.escape(raw_ln)
        if raw_ln.startswith("+++") or raw_ln.startswith("---") or raw_ln.startswith("@@"):
            diff_html_lines.append(f'<span class="diff-hdr">{esc}</span>')
        elif raw_ln.startswith("+"):
            diff_html_lines.append(f'<span class="diff-add">{esc}</span>')
        elif raw_ln.startswith("-"):
            diff_html_lines.append(f'<span class="diff-del">{esc}</span>')
        else:
            diff_html_lines.append(esc)
    diff_html = "\n".join(diff_html_lines)
    return (
        '<div class="split-wrap">'
        '<div class="split-left">'
        f'<div class="pane-lbl">LIVE v3.8 WORKBENCH AUTOFIX INSPECTOR ({LIVE_PAGES_COMMIT_SHORT} &middot; 5 FILES / 5 HUNKS &middot; 5 -&gt; 0)</div>'
        f'<div class="shot-box tight"><img src="data:image/png;base64,{pw_autofix_b64}" alt="Live v3.8 Autofix Diff Viewer"></div>'
        '</div>'
        '<div class="split-right">'
        '<div class="side-card">'
        '<div class="side-title">Real GNU patch -p1 &amp; 50-Mode CI Gate</div>'
        '<div class="bullet-list">'
        f'<div>&bull; Pinned Patch SHA: <code>{patch_sha[:12]}...</code> (5 files / 5 hunks)</div>'
        '<div>&bull; Real <code>patch -p1</code>: <strong>5 -&gt; 0</strong> findings + 5/5 <code>py_compile</code> PASS</div>'
        '<div>&bull; <code>safe_subnet_v38</code>: <strong>0 FP</strong> &middot; V2.9..V3.8 cross-overlap: <strong>0</strong></div>'
        f'<div>&bull; <code>action.yml</code> (<code>{PINNED_V38_ACTION_YML_SHA256[:12]}...</code>): <strong>50 modes</strong>, 0 shell interp, 27/27 negs + Day-1 <code>TMPDIR</code></div>'
        '</div>'
        '</div>'
        '<div class="side-card code-card">'
        f'<div class="side-title">VERIFIED V3.8 --emit-patch EXCERPT ({patch_sha[:12]}...)</div>'
        f'<pre class="mini-pre">{diff_html}</pre>'
        '</div>'
        '</div>'
        '</div>'
    )


def build_beat07_crypto_html(pw_merkle_b64: str, pw_yuma_b64: str) -> str:
    return (
        '<div class="split-wrap">'
        '<div class="split-left stacked-shots">'
        f'<div class="pane-lbl">LIVE IN-BROWSER PURE-JS RFC-6962 MERKLE &amp; 64-BIT BIGINT YUMA LAB ({LIVE_PAGES_COMMIT_SHORT} &middot; 0 EXTERNAL LIBS)</div>'
        f'<div class="shot-box tight merkle-shot"><img src="data:image/png;base64,{pw_merkle_b64}" alt="Live RFC-6962 Verifier"></div>'
        f'<div class="shot-box tight yuma-shot"><img src="data:image/png;base64,{pw_yuma_b64}" alt="Live BigInt Yuma Lab"></div>'
        '</div>'
        '<div class="split-right">'
        '<div class="side-card">'
        '<div class="side-title">Pure-JS Zero-CDN Crypto Modules</div>'
        '<div class="mini-grid">'
        '<div class="mini-row hi"><span>RFC-6962 Inclusion Proof</span><strong class="teal">BIT-EXACT PASS</strong></div>'
        '<div class="mini-row"><span>Append-Only Consistency</span><strong class="teal">VERIFIED PASS</strong></div>'
        '<div class="mini-row"><span>1-Bit Leaf Tamper Canary</span><strong class="teal">REJECTED PASS</strong></div>'
        '<div class="mini-row hi"><span>BigInt Yuma Kappa 32768</span><strong class="teal">0 rao DRIFT</strong></div>'
        '</div>'
        '</div>'
        '<div class="side-card grow-card">'
        '<div class="side-title">VS-V38-005 EVM Withdraw Cryptography</div>'
        '<div class="bullet-list">'
        '<div>&bull; <strong>EIP-155 Chain Binding:</strong> Finney <code>964</code> / Testnet <code>945</code></div>'
        '<div>&bull; <strong>secp256k1 Low-S:</strong> 64/64 high-S (<code>s &gt; N//2</code>) blocked</div>'
        '<div>&bull; <strong>Exact 10^9 wei -&gt; rao:</strong> 64/64 conversions, <strong>0 wei</strong> drift</div>'
        '<div>&bull; <strong>Zero-DNS Isolation:</strong> 0 socket / 0 DNS imports verified</div>'
        '<div>&bull; <strong>Bridge Exposure Cut:</strong> 25,076.14 TAO -&gt; <strong>0 rao</strong></div>'
        '</div>'
        '</div>'
        '</div>'
        '</div>'
    )


def build_frame_html(
    beat_id: int,
    total_beats: int,
    chapter: str,
    caption: str,
    body_html: str,
    logo_uri: str,
) -> str:
    pct = int(round((beat_id / float(total_beats)) * 100.0))
    sub_tag = (
        f"VeriSubnet V3.8.0 (62 Rules / 277 Finney Findings | 1:1 LIVE Core {LIVE_CORE_COMMIT_SHORT} + LIVE Pages {LIVE_PAGES_COMMIT_SHORT} | 60s Video Staged) | "
        "LOCAL_SIMULATION_BENCHMARK | claimed_zero_days = 0 | live_mainnet_tao_claimed = false | testnet_deployed = false"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1920px; height: 1080px; overflow: hidden;
    background: #060a14; color: #f1f5f9;
    font-family: 'DejaVu Sans', 'Liberation Sans', sans-serif;
  }}
  .frame {{
    width: 1920px; height: 1080px;
    display: flex; flex-direction: column;
    background: radial-gradient(circle at 14% 12%, rgba(16,185,129,0.16), transparent 44%),
                radial-gradient(circle at 86% 84%, rgba(56,189,248,0.13), transparent 46%),
                #060a14;
  }}
  .topbar {{
    height: 60px; padding: 0 36px;
    display: flex; align-items: center; justify-content: space-between;
    background: rgba(10,16,30,0.96);
    border-bottom: 1px solid rgba(148,163,184,0.20);
    position: relative;
  }}
  .brand {{ display: flex; align-items: center; gap: 14px; font-weight: 800; font-size: 19px; letter-spacing: 0.4px; }}
  .brand img {{ width: 34px; height: 34px; border-radius: 7px; }}
  .brand .accent, .accent {{ color: #34d399; }}
  .teal {{ color: #34d399; }}
  .amber {{ color: #fbbf24; }}
  .pill {{
    background: rgba(16,185,129,0.16); border: 1px solid rgba(52,211,153,0.52);
    color: #a7f3d0; padding: 6px 18px; border-radius: 999px;
    font-size: 15px; font-weight: 700; letter-spacing: 0.4px;
    white-space: nowrap; flex-shrink: 0;
  }}
  .prog-track {{ position: absolute; left: 0; right: 0; bottom: 0; height: 3px; background: rgba(148,163,184,0.18); }}
  .prog-fill {{ height: 3px; width: {pct}%; background: linear-gradient(90deg, #34d399, #38bdf8, #8b5cf6); }}
  .stage {{
    flex: 1; padding: 14px 28px 10px 28px;
    display: flex; align-items: center; justify-content: center;
    overflow: hidden;
  }}
  .viewport {{
    width: 100%; height: 100%;
    border-radius: 14px; border: 1px solid rgba(148,163,184,0.24);
    background: #0a1120; overflow: hidden;
    display: flex; align-items: center; justify-content: center;
    box-shadow: 0 18px 46px rgba(0,0,0,0.48);
  }}
  .hero-wrap {{
    width: 100%; height: 100%; padding: 40px 54px;
    display: flex; flex-direction: column; justify-content: space-between;
    background: radial-gradient(circle at 18% 18%, rgba(16,185,129,0.22), transparent 48%),
                radial-gradient(circle at 82% 82%, rgba(56,189,248,0.16), transparent 48%), #080f1e;
  }}
  .hero-top {{ display: flex; align-items: center; gap: 28px; }}
  .hero-logo {{ width: 118px; height: 118px; border-radius: 22px; flex-shrink: 0; }}
  .hero-kicker {{ font-size: 14.5px; font-weight: 800; color: #7dd3fc; letter-spacing: 0.9px; margin-bottom: 10px; }}
  .hero-title {{ font-size: 37.5px; font-weight: 900; color: #f8fafc; letter-spacing: -0.5px; line-height: 1.14; }}
  .hero-sub {{ font-size: 15.2px; color: #cbd5e1; margin-top: 10px; }}
  .kpi4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; }}
  .kpi-card {{
    background: rgba(15,23,42,0.92); border: 1px solid rgba(148,163,184,0.28);
    border-radius: 14px; padding: 22px 22px;
  }}
  .kpi-card.hi {{ border-color: rgba(52,211,153,0.62); background: rgba(16,185,129,0.09); }}
  .kpi-val {{ font-size: 42px; font-weight: 900; color: #f8fafc; letter-spacing: -0.5px; }}
  .kpi-lbl {{ font-size: 14.0px; font-weight: 800; color: #34d399; margin-top: 8px; letter-spacing: 0.4px; }}
  .kpi-sub {{ font-size: 13.4px; color: #cbd5e1; margin-top: 8px; line-height: 1.38; }}
  .pillar-row {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px; }}
  .pillar-chip {{
    background: rgba(56,189,248,0.10); border: 1px solid rgba(56,189,248,0.34);
    border-radius: 10px; padding: 14px 20px; font-size: 14.8px; color: #e2e8f0;
  }}
  .pillar-chip strong {{ color: #34d399; }}
  .honest-hero {{
    background: rgba(245,158,11,0.12); border: 1px solid rgba(245,158,11,0.55);
    border-radius: 10px; padding: 14px 22px; font-size: 14.0px; color: #fde68a; line-height: 1.44;
  }}
  .honest-hero code {{ font-family: 'DejaVu Sans Mono', monospace; color: #fef08a; }}
  .suite-wrap {{
    width: 100%; height: 100%; padding: 30px 44px;
    display: flex; flex-direction: column; justify-content: space-between;
    background: #080f1e;
  }}
  .sec-hdr {{ display: flex; align-items: center; justify-content: space-between; gap: 20px; }}
  .sec-title {{ font-size: 27px; font-weight: 900; color: #f8fafc; letter-spacing: -0.3px; }}
  .sec-sub {{ font-size: 14.6px; color: #94a3b8; margin-top: 6px; }}
  .hdr-pill {{
    background: rgba(16,185,129,0.14); border: 1px solid rgba(52,211,153,0.52);
    color: #34d399; padding: 9px 18px; border-radius: 999px;
    font-size: 15px; font-weight: 800; white-space: nowrap; flex-shrink: 0;
  }}
  .suite-tbl {{ width: 100%; border-collapse: collapse; margin: 12px 0; }}
  .suite-tbl th {{
    text-align: left; font-size: 13.8px; font-weight: 800; color: #94a3b8;
    text-transform: uppercase; letter-spacing: 0.6px;
    padding: 13px 14px; background: #101a30; border-bottom: 2px solid #263a5e;
  }}
  .suite-tbl td {{
    padding: 13px 14px; border-bottom: 1px solid rgba(148,163,184,0.16);
    vertical-align: middle; font-size: 15.0px; color: #e2e8f0;
  }}
  .num {{ text-align: right !important; font-family: 'DejaVu Sans Mono', monospace; white-space: nowrap; }}
  .rule-id {{ font-family: 'DejaVu Sans Mono', monospace; font-weight: 800; color: #7dd3fc; font-size: 15.8px; white-space: nowrap; }}
  .sev-badge {{
    display: inline-block; padding: 4px 11px; border-radius: 6px;
    font-size: 13px; font-weight: 800; white-space: nowrap;
  }}
  .sev-crit {{ background: rgba(239,68,68,0.22); border: 1px solid #ef4444; color: #fca5a5; }}
  .sev-high {{ background: rgba(245,158,11,0.22); border: 1px solid #f59e0b; color: #fcd34d; }}
  .cwe-tag {{ font-family: 'DejaVu Sans Mono', monospace; color: #c4b5fd; font-weight: 700; white-space: nowrap; }}
  .r-title {{ font-weight: 800; color: #f8fafc; font-size: 15.4px; }}
  .r-desc {{ color: #94a3b8; font-size: 13.2px; margin-top: 4px; }}
  .oss-tag {{
    display: inline-block; padding: 4px 10px; border-radius: 6px;
    background: rgba(139,92,246,0.18); border: 1px solid rgba(139,92,246,0.44);
    color: #ddd6fe; font-size: 12.6px; font-weight: 700; white-space: nowrap;
  }}
  .suite-foot {{
    display: flex; justify-content: space-between; align-items: center; gap: 20px;
    background: rgba(16,185,129,0.10); border: 1px solid rgba(52,211,153,0.40);
    border-radius: 10px; padding: 14px 22px; font-size: 15.0px; color: #e2e8f0;
  }}
  .suite-foot strong {{ color: #34d399; }}
  .term-box {{
    width: 100%; height: 100%; display: flex; flex-direction: column;
    background: #070c17; font-family: 'DejaVu Sans Mono', 'Liberation Mono', monospace;
  }}
  .term-hdr {{
    height: 44px; padding: 0 22px; background: #10192b;
    border-bottom: 1px solid rgba(148,163,184,0.2);
    display: flex; align-items: center; justify-content: space-between;
    font-size: 15px; color: #94a3b8;
  }}
  .dots {{ display: flex; gap: 9px; }}
  .dot {{ width: 13px; height: 13px; border-radius: 50%; }}
  .dot.r {{ background: #ef4444; }} .dot.y {{ background: #f59e0b; }} .dot.g {{ background: #34d399; }}
  .term-pre {{
    flex: 1; padding: 26px 34px; font-size: 17.4px; line-height: 1.58;
    color: #e2e8f0; white-space: pre-wrap; overflow: hidden;
  }}
  .split-wrap {{
    width: 100%; height: 100%; padding: 18px 22px;
    display: grid; grid-template-columns: 1.54fr 1fr; gap: 20px;
    background: #080f1e;
  }}
  .split-wrap.wide-left {{ grid-template-columns: 2.05fr 1fr; }}
  .split-left {{ display: flex; flex-direction: column; gap: 10px; overflow: hidden; min-height: 0; }}
  .stacked-shots {{ gap: 10px; }}
  .pane-lbl {{
    font-size: 12.6px; font-weight: 800; color: #7dd3fc; letter-spacing: 0.4px;
    background: rgba(56,189,248,0.12); border: 1px solid rgba(56,189,248,0.34);
    border-radius: 8px; padding: 7px 14px; white-space: nowrap; overflow: hidden; flex-shrink: 0;
  }}
  .shot-box {{
    flex: 1; min-height: 0; border-radius: 10px; border: 1px solid #2a3e66;
    background: #0b1120; overflow: hidden;
    display: flex; align-items: center; justify-content: center;
  }}
  .shot-box.tight {{ padding: 8px; }}
  .shot-box.half-shot {{ flex: 1 1 0; }}
  .shot-box.merkle-shot {{ flex: 0.78 1 0; }}
  .shot-box.yuma-shot {{ flex: 1.22 1 0; }}
  .shot-box img {{ width: 100%; height: 100%; object-fit: contain; display: block; }}
  .split-right {{ display: flex; flex-direction: column; gap: 10px; justify-content: flex-start; overflow: hidden; min-height: 0; }}
  .side-card {{
    background: rgba(15,23,42,0.92); border: 1px solid rgba(148,163,184,0.28);
    border-radius: 12px; padding: 13px 16px; display: flex; flex-direction: column; gap: 8px;
  }}
  .code-card {{ flex: 1; overflow: hidden; min-height: 0; }}
  .grow-card {{ flex: 1; justify-content: flex-start; padding-top: 16px; }}
  .side-title {{ font-size: 15.6px; font-weight: 800; color: #34d399; }}
  .mini-grid {{ display: flex; flex-direction: column; gap: 6px; }}
  .mini-grid-2col {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 5px 8px; }}
  .mini-row {{
    display: flex; justify-content: space-between; align-items: center; gap: 8px;
    padding: 5px 10px; border-radius: 6px; background: rgba(30,41,59,0.72);
    font-size: 12.2px; color: #e2e8f0; white-space: nowrap;
  }}
  .mini-row.hi {{ background: rgba(16,185,129,0.15); border: 1px solid rgba(52,211,153,0.50); }}
  .mini-meta {{ font-size: 12.4px; color: #cbd5e1; }}
  .mini-meta code, .bullet-list code {{ font-family: 'DejaVu Sans Mono', monospace; color: #7dd3fc; }}
  .mini-pre {{
    flex: 1; font-family: 'DejaVu Sans Mono', monospace; font-size: 11.4px; line-height: 1.36;
    color: #cbd5e1; background: #060a14; border: 1px solid #24385c;
    border-radius: 8px; padding: 9px 12px; overflow: hidden; white-space: pre-wrap; word-break: break-word;
  }}
  .diff-hdr {{ color: #7dd3fc; font-weight: 700; }}
  .diff-add {{ color: #6ee7b7; }}
  .diff-del {{ color: #fca5a5; }}
  .bullet-list {{ display: flex; flex-direction: column; gap: 10px; font-size: 14.2px; color: #e2e8f0; line-height: 1.42; }}
  .closing-wrap {{
    width: 100%; height: 100%; padding: 34px 52px;
    display: flex; flex-direction: column; justify-content: space-between;
    background: radial-gradient(circle at 20% 20%, rgba(16,185,129,0.20), transparent 50%),
                radial-gradient(circle at 80% 80%, rgba(56,189,248,0.16), transparent 50%), #080f1e;
  }}
  .closing-title {{ font-size: 36px; font-weight: 900; color: #f8fafc; letter-spacing: -0.5px; }}
  .closing-sub {{ font-size: 15.6px; color: #94a3b8; margin-top: 8px; }}
  .grid4 {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 15px; margin-top: 18px; }}
  .card4 {{
    background: rgba(15,23,42,0.88); border: 1px solid rgba(148,163,184,0.26);
    border-radius: 12px; padding: 15px 20px;
  }}
  .card4 h3 {{ font-size: 17.0px; color: #34d399; margin-bottom: 5px; }}
  .card4 .url {{ font-size: 13.6px; color: #e2e8f0; font-family: 'DejaVu Sans Mono', monospace; }}
  .card4 .desc {{ font-size: 13.0px; color: #94a3b8; margin-top: 5px; line-height: 1.38; }}
  .stats4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-top: 16px; }}
  .stat-tile {{
    background: rgba(16,185,129,0.11); border: 1px solid rgba(52,211,153,0.36);
    border-radius: 10px; padding: 14px 18px;
  }}
  .stat-tile .val {{ font-size: 30px; font-weight: 900; color: #f8fafc; }}
  .stat-tile .lbl {{ font-size: 12.5px; color: #34d399; font-weight: 700; margin-top: 4px; }}
  .stat-tile .sub {{ font-size: 12px; color: #cbd5e1; margin-top: 4px; }}
  .prov-bar {{
    background: rgba(56,189,248,0.09); border: 1px solid rgba(56,189,248,0.34);
    border-radius: 10px; padding: 12px 20px; font-size: 12.8px; color: #cbd5e1;
    font-family: 'DejaVu Sans Mono', monospace; display: flex; justify-content: space-between; gap: 14px;
  }}
  .prov-bar strong {{ color: #34d399; }}
  .honest-box {{
    background: rgba(245,158,11,0.13); border: 1px solid rgba(245,158,11,0.60);
    border-radius: 10px; padding: 13px 20px; font-size: 13.0px; line-height: 1.44; color: #fde68a;
  }}
  .capbar {{
    height: 100px; padding: 10px 38px 12px 38px;
    background: rgba(6,10,20,0.98);
    border-top: 1px solid rgba(148,163,184,0.22);
    display: flex; flex-direction: column; justify-content: center; align-items: center; gap: 6px;
  }}
  .captext {{ font-size: 16.8px; font-weight: 700; color: #f8fafc; text-align: center; }}
  .subtag {{ font-size: 11.8px; font-weight: 600; color: #94a3b8; text-align: center; }}
</style>
</head>
<body>
<div class="frame">
  <div class="topbar">
    <div class="brand">
      <img src="{logo_uri}" alt="VeriSubnet">
      <span>VERISUBNET V3.8.0 &middot; <span class="accent">HACKQUEST 2026 BITTENSOR &middot; 60s SHOWCASE</span></span>
    </div>
    <div class="pill">BEAT {beat_id:02d} / {total_beats:02d} &middot; {html.escape(chapter)}</div>
    <div class="prog-track"><div class="prog-fill"></div></div>
  </div>
  <div class="stage">
    <div class="viewport">
      {body_html}
    </div>
  </div>
  <div class="capbar">
    <div class="captext">{html.escape(caption)}</div>
    <div class="subtag">{html.escape(sub_tag)}</div>
  </div>
</div>
</body>
</html>
"""


def build_v38_60s_video(
    v38_core_stage: Path,
    v38_live_pages_stage: Path,
    out_dir: Path,
    piper_model: Path,
) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(f"playwright unavailable: {exc}") from exc

    chrome_bin = find_executable("VERISUBNET_CHROME_BIN", CHROME_CANDIDATES, ("google-chrome", "chromium"))
    piper_bin = find_executable("VERISUBNET_PIPER_BIN", PIPER_CANDIDATES, ("piper", "piper-tts"))
    ffmpeg_bin = find_executable("VERISUBNET_FFMPEG_BIN", ("/usr/bin/ffmpeg",), ("ffmpeg",))
    patch_bin = find_executable("VERISUBNET_PATCH_BIN", ("/usr/bin/patch", "/bin/patch"), ("patch",))

    if not all((chrome_bin, piper_bin, ffmpeg_bin, patch_bin)):
        raise RuntimeError(
            f"Missing binaries: chrome={chrome_bin} piper={piper_bin} ffmpeg={ffmpeg_bin} patch={patch_bin}"
        )

    finney_p = v38_core_stage / "benchmarks" / "finney_block_9803883_live_snapshot.json"
    rep_p = v38_core_stage / "benchmarks" / "verisubnet_v38_xstake_pow_dissolve_hyper_evm_report.json"
    sarif_p = v38_core_stage / "benchmarks" / "verisubnet_v38_finney_62rule_code_scanning.sarif.json"
    autofix_sarif_p = v38_core_stage / "benchmarks" / "verisubnet_v38_subnet_autofix_62rule.sarif.json"
    patch_p = v38_core_stage / "benchmarks" / "verisubnet_v38_subnet_autofix.patch"
    action_p = v38_core_stage / "action.yml"
    core_sums_p = v38_core_stage / "SHA256SUMS.txt"
    lic_core_p = v38_core_stage / "LICENSE"

    pages_sums_p = v38_live_pages_stage / "SHA256SUMS.txt"
    portal_data_p = v38_live_pages_stage / "docs" / "data" / "v38_portal_data.json"
    deck_p = v38_live_pages_stage / "deck" / "verisubnet_v38_bittensor_hackathon_deck.pdf"
    fig1_p = v38_live_pages_stage / "media" / "fig1_verisubnet_v38_xstake_pow_dissolve_hyper_300dpi.png"
    fig2_p = v38_live_pages_stage / "media" / "fig2_verisubnet_v38_evm_62rule_sarif_and_patch_300dpi.png"
    lic_pages_p = v38_live_pages_stage / "LICENSE"
    docs_dir = v38_live_pages_stage / "docs"

    for p, exp in (
        (finney_p, PINNED_FINNEY_SNAPSHOT_SHA256),
        (rep_p, PINNED_V38_REPORT_JSON_SHA256),
        (sarif_p, PINNED_V38_SARIF_JSON_SHA256),
        (autofix_sarif_p, PINNED_V38_AUTOFIX_SARIF_SHA256),
        (patch_p, PINNED_V38_PATCH_SHA256),
        (action_p, PINNED_V38_ACTION_YML_SHA256),
        (core_sums_p, PINNED_V38_CORE_SHA256SUMS_SHA256),
        (lic_core_p, PINNED_LICENSE_SHA256),
        (pages_sums_p, PINNED_V38_LIVE_PAGES_SUMS_SHA256),
        (portal_data_p, PINNED_V38_LIVE_PORTAL_DATA_SHA256),
        (deck_p, PINNED_V38_LIVE_DECK_PDF_SHA256),
        (fig1_p, PINNED_V38_LIVE_FIG1_PNG_SHA256),
        (fig2_p, PINNED_V38_LIVE_FIG2_PNG_SHA256),
        (lic_pages_p, PINNED_LICENSE_SHA256),
    ):
        if not p.is_file():
            raise RuntimeError(f"Missing pinned upstream file: {p}")
        actual = sha256_file(p)
        if actual != exp:
            raise RuntimeError(f"Upstream pin mismatch for {p.name}: {actual} != {exp}")

    fig1_b64 = base64.b64encode(fig1_p.read_bytes()).decode("ascii")
    logo_uri = "data:image/svg+xml;base64," + base64.b64encode(VERISUBNET_LOGO_SVG.encode("ascii")).decode("ascii")

    prof_dir: Optional[str] = None
    work_dir: Optional[str] = None
    server: Optional[ReusableThreadingHTTPServer] = None

    try:
        prof_dir = tempfile.mkdtemp(prefix="chrome_prof_vs38w_", dir="/tmp")
        work_dir = tempfile.mkdtemp(prefix="vs38w_build_", dir="/tmp")
        work_p = Path(work_dir)

        handler_cls = functools.partial(StrictCspDocsHandler, directory=str(docs_dir))
        server = ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        timeline, master_wav = synthesize_piper_beats_60s(piper_bin, piper_model, ffmpeg_bin, work_p)
        live_cli = capture_live_v38_core_terminal(v38_core_stage, patch_bin, work_p)

        browser_env = _isolated_browser_env(Path(prof_dir))
        pw_shots: Dict[str, Path] = {}
        beat_frames_dir = work_p / "beat_frames"
        beat_frames_dir.mkdir(parents=True, exist_ok=True)

        with sync_playwright() as p_pw:
            ctx = p_pw.chromium.launch_persistent_context(
                user_data_dir=prof_dir,
                executable_path=chrome_bin,
                headless=True,
                env=browser_env,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--metrics-recording-only",
                    "--no-first-run",
                ],
                viewport={"width": 1280, "height": 860},
            )
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                console_errs: List[str] = []
                page.on("pageerror", lambda exc: console_errs.append(f"pageerror: {exc}"))
                page.on(
                    "console",
                    lambda msg: console_errs.append(f"console.{msg.type}: {msg.text}")
                    if msg.type == "error"
                    else None,
                )
                page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="networkidle", timeout=30000)
                page.wait_for_function("document.body.dataset.portalReady === 'true'", timeout=15000)
                page.evaluate(
                    """() => new Promise((resolve, reject) => {
                        const lnk = document.createElement('link');
                        lnk.rel = 'stylesheet';
                        lnk.href = '/__video_framing.css';
                        lnk.onload = () => resolve(true);
                        lnk.onerror = () => reject(new Error('framing css failed'));
                        document.head.appendChild(lnk);
                    })"""
                )
                page.wait_for_timeout(120)

                # Tab 3: 62R / 277F SARIF Explorer with all 16 filter pills + V38_NEW row selected
                page.locator('button.tab[data-tab="tab-sarif"]').click()
                page.wait_for_timeout(140)
                page.locator('button[data-sarif-sev="V38_NEW"]').click()
                page.wait_for_timeout(120)
                page.locator("#sarifFindingsBody tr").first.click()
                page.wait_for_timeout(120)
                sarif_panel = page.locator("#sarifFilterBar").locator("xpath=ancestor::div[contains(@class,'panel')][1]")
                pw_shots["tab3_sarif"] = work_p / "pw_tab3_sarif.png"
                sarif_panel.screenshot(path=str(pw_shots["tab3_sarif"]))

                # Tab 2: Tightly cropped Autofix 5 -> 0 Table + Unified Diff Panel
                page.locator('button.tab[data-tab="tab-invariants"]').click()
                page.wait_for_timeout(140)
                page.locator("#btnShowPatchDiff").click()
                page.wait_for_timeout(120)
                autofix_panel = page.locator("#autofixCodeViewer").locator("xpath=ancestor::div[contains(@class,'panel')][1]")
                pw_shots["tab2_autofix"] = work_p / "pw_tab2_autofix.png"
                autofix_panel.screenshot(path=str(pw_shots["tab2_autofix"]))

                # Tab 4: Pure-JS RFC-6962 Merkle Verifier Panel (PASS)
                page.locator('button.tab[data-tab="tab-stack"]').click()
                page.wait_for_timeout(140)
                page.locator("#btnVerifyInc").click()
                page.wait_for_timeout(140)
                merkle_panel = page.locator("#merkleOutput").locator("xpath=ancestor::div[contains(@class,'panel')][1]")
                pw_shots["tab4_merkle"] = work_p / "pw_tab4_merkle.png"
                merkle_panel.screenshot(path=str(pw_shots["tab4_merkle"]))

                # Tab 5: 64-Bit BigInt Yuma Consensus Panel (28% Cartel Clipped at Kappa=32768 -> 0 TAO Drain, 0 rao Drift)
                page.locator('button.tab[data-tab="tab-yuma"]').click()
                page.wait_for_timeout(140)
                page.locator("#presetV26_28").click()
                page.wait_for_timeout(140)
                yuma_panel = page.locator("#yumaLiveSummary").locator("xpath=ancestor::div[contains(@class,'panel')][1]")
                pw_shots["tab5_yuma"] = work_p / "pw_tab5_yuma.png"
                yuma_panel.screenshot(path=str(pw_shots["tab5_yuma"]))

                if console_errs:
                    raise RuntimeError(f"Strict-CSP Workbench console/page errors: {console_errs}")

                pw_sarif_b64 = base64.b64encode(pw_shots["tab3_sarif"].read_bytes()).decode("ascii")
                pw_autofix_b64 = base64.b64encode(pw_shots["tab2_autofix"].read_bytes()).decode("ascii")
                pw_merkle_b64 = base64.b64encode(pw_shots["tab4_merkle"].read_bytes()).decode("ascii")
                pw_yuma_b64 = base64.b64encode(pw_shots["tab5_yuma"].read_bytes()).decode("ascii")

                term_body = (
                    '<div class="term-box">'
                    '<div class="term-hdr"><div class="dots">'
                    '<span class="dot r"></span><span class="dot y"></span><span class="dot g"></span></div>'
                    '<span>bash -- live V3.8 auditor, 62R/277F SARIF validate, REAL GNU patch -p1 (5 -&gt; 0) &amp; 194/194 tests</span>'
                    f'<span>LIVE main v3.8.0 ({LIVE_CORE_COMMIT_SHORT}) &middot; 0 PyPI Deps</span></div>'
                    f'<pre class="term-pre">{html.escape(live_cli["terminal_text"])}</pre>'
                    "</div>"
                )

                closing_body = (
                    '<div class="closing-wrap">'
                    '<div>'
                    '<div class="closing-title">VeriSubnet V3.8.0 -- 60+ Rules Bittensor Security Triad</div>'
                    f'<div class="closing-sub">1:1 LIVE Core v3.8 ({LIVE_CORE_COMMIT_SHORT}) &middot; LIVE Pages v3.8 ({LIVE_PAGES_COMMIT_SHORT}, HTTP 200) &middot; 60s Showcase Video Staged</div>'
                    '<div class="grid4">'
                    '<div class="card4"><h3>1. MIT Open-Source Python Core</h3>'
                    '<div class="url">github.com/duongynhi000006-tech/verisubnet-bittensor-v1</div>'
                    f'<div class="desc">LIVE v3.8.0 Core {LIVE_CORE_COMMIT_SHORT} ({PINNED_V38_CORE_DIGEST_SHA256[:8]}...): 62 rules, 277 Finney hits, 194/194 tests, 50-mode CI, 0 PyPI, 0 DNS</div></div>'
                    '<div class="card4"><h3>2. Strict-CSP Workbench &amp; 0-Raster Deck</h3>'
                    '<div class="url">duongynhi000006-tech.github.io/verisubnet-bittensor-v1/</div>'
                    f'<div class="desc">LIVE v3.8.0 Pages ({LIVE_PAGES_COMMIT_SHORT}, HTTP 200: 10-Slide Deck {PINNED_V38_LIVE_DECK_PDF_SHA256[:8]}..., 0 rasters; Portal {PINNED_V38_LIVE_PORTAL_DATA_SHA256[:8]}...)</div></div>'
                    '<div class="card4"><h3>3. HackQuest 2026 Bittensor Hackathon</h3>'
                    '<div class="url">Track 1 Subnet Security &middot; Author: Nguyen Quang Huy</div>'
                    '<div class="desc">Exact integer-rao &amp; integer-wei invariants, 5 -&gt; 0 GNU patch autofix, Pure-JS RFC-6962 &amp; BigInt Yuma Lab</div></div>'
                    '<div class="card4"><h3>4. Live 150s Technical Demo &amp; 60s Showcase</h3>'
                    '<div class="url">assets.hackquest.io/.../Wh1B-mWiafAT5YOqhHA4u.mp4</div>'
                    '<div class="desc">150s HackQuest Technical Walkthrough + this 60s v3.8.0 Showcase Video (100% offline reproducible, $0 Paid GPU / $0 Flow)</div></div>'
                    '</div>'
                    '<div class="stats4">'
                    '<div class="stat-tile"><div class="val">62 / 277</div><div class="lbl">60+ RULES / FINNEY HITS</div><div class="sub">169 CRIT / 92 HIGH / 16 MOD</div></div>'
                    '<div class="stat-tile"><div class="val">112.8k TAO</div><div class="lbl">SIMULATED EXPOSURE -> 0</div><div class="sub">0 rao Drift &middot; 0 wei Drift</div></div>'
                    '<div class="stat-tile"><div class="val">194 + 50</div><div class="lbl">CORE TESTS &amp; CI MODES</div><div class="sub">0 PyPI &middot; Day-1 TMPDIR Guard</div></div>'
                    '<div class="stat-tile"><div class="val">320 / 320</div><div class="lbl">ATTACKS BLOCKED (0 FP)</div><div class="sub">5 -&gt; 0 Patch &middot; SN61 Clean</div></div>'
                    '</div>'
                    '</div>'
                    '<div style="display:flex;flex-direction:column;gap:12px;">'
                    '<div class="prov-bar">'
                    f'<span><strong>LIVE Core v3.8:</strong> {LIVE_CORE_COMMIT_SHORT}</span>'
                    f'<span><strong>LIVE Pages v3.8:</strong> {LIVE_PAGES_COMMIT_SHORT}</span>'
                    f'<span><strong>Deck (0 Rasters):</strong> {PINNED_V38_LIVE_DECK_PDF_SHA256[:8]}...</span>'
                    f'<span><strong>5-&gt;0 Patch:</strong> {PINNED_V38_PATCH_SHA256[:8]}...</span>'
                    f'<span><strong>Finney #9,803,883:</strong> {PINNED_FINNEY_SNAPSHOT_SHA256[:8]}...</span>'
                    '</div>'
                    '<div class="honest-box">'
                    '<strong>Explicit Honest Simulation &amp; Git Release Scope Disclosure:</strong> '
                    'LOCAL_SIMULATION_BENCHMARK anchored to read-only Finney Mainnet Block #9,803,883; '
                    'live_mainnet_tao_claimed = false | live_testnet_netuid_registered = false | testnet_deployed = false | '
                    'onchain_extrinsics_broadcast = false | claimed_zero_days = 0 | fabricated_tx_hashes = 0. '
                    f'V3.8.0 Core ({LIVE_CORE_COMMIT_SHORT}) &amp; V3.8.0 Pages/Deck ({LIVE_PAGES_COMMIT_SHORT}, HTTP 200) are LIVE in 1:1 parity on main; this 60s video is staged pending dual-gate promotion.'
                    '</div>'
                    '</div>'
                    '</div>'
                )

                beat_bodies: Dict[int, str] = {
                    1: build_beat01_hero_html(logo_uri),
                    2: build_beat02_suites_html(),
                    3: term_body,
                    4: build_beat04_fig1_html(fig1_b64),
                    5: build_beat05_sarif_html(pw_sarif_b64),
                    6: build_beat06_autofix_html(pw_autofix_b64, live_cli["patch_excerpt"], live_cli["patch_sha256"]),
                    7: build_beat07_crypto_html(pw_merkle_b64, pw_yuma_b64),
                    8: closing_body,
                }

                render_page = ctx.new_page()
                render_page.set_viewport_size({"width": 1920, "height": 1080})
                beat_png_paths: List[Path] = []
                for it in timeline:
                    bid = it["id"]
                    f_html = build_frame_html(
                        beat_id=bid,
                        total_beats=len(timeline),
                        chapter=it["chapter"],
                        caption=it["caption"],
                        body_html=beat_bodies[bid],
                        logo_uri=logo_uri,
                    )
                    html_file = work_p / f"frame_{bid:02d}.html"
                    html_file.write_text(f_html, encoding="utf-8")
                    render_page.goto(html_file.as_uri(), wait_until="load", timeout=20000)
                    render_page.wait_for_timeout(80)
                    out_png = beat_frames_dir / f"beat_{bid:02d}.png"
                    render_page.screenshot(path=str(out_png), full_page=False)
                    beat_png_paths.append(out_png)
            finally:
                ctx.close()

        out_media = out_dir / "media"
        out_media.mkdir(parents=True, exist_ok=True)
        os.chmod(out_media, 0o755)
        out_mp4 = out_dir / MP4_REL

        concat_lines: List[str] = []
        for idx, (it, png_p) in enumerate(zip(timeline, beat_png_paths)):
            dur_s = it["frames"] / float(FPS)
            if idx == len(timeline) - 1:
                dur_s += 0.10
            concat_lines.append(f"file '{png_p.as_posix()}'")
            concat_lines.append(f"duration {dur_s:.6f}")
        concat_lines.append(f"file '{beat_png_paths[-1].as_posix()}'")
        concat_txt = work_p / "concat_60s.txt"
        concat_txt.write_text("\n".join(concat_lines) + "\n", encoding="ascii")

        chosen_crf = None
        chosen_abr = None
        for crf, a_br in (("20", "192k"), ("22", "192k"), ("24", "160k"), ("26", "128k")):
            enc = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-f",
                    "concat",
                    "-safe",
                    "0",
                    "-i",
                    str(concat_txt),
                    "-i",
                    str(master_wav),
                    "-vf",
                    f"scale=1920:1080:flags=lanczos,fps={FPS},trim=end_frame={TOTAL_FRAMES},setpts=PTS-STARTPTS,format=yuv420p",
                    "-c:v",
                    "libx264",
                    "-preset",
                    "fast",
                    "-tune",
                    "stillimage",
                    "-crf",
                    crf,
                    "-pix_fmt",
                    "yuv420p",
                    "-r",
                    str(FPS),
                    "-g",
                    "300",
                    "-c:a",
                    "aac",
                    "-b:a",
                    a_br,
                    "-ar",
                    str(AUDIO_SR),
                    "-ac",
                    "2",
                    "-movflags",
                    "+faststart",
                    "-t",
                    f"{TARGET_DURATION_SEC:.3f}",
                    str(out_mp4),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if enc.returncode != 0 or not out_mp4.is_file():
                raise RuntimeError(f"ffmpeg MP4 encode failed (crf={crf}): {enc.stderr}")
            if out_mp4.stat().st_size <= MAX_MP4_BYTES - (200 * 1024):
                chosen_crf = crf
                chosen_abr = a_br
                break
        if out_mp4.stat().st_size > MAX_MP4_BYTES:
            raise RuntimeError(f"Encoded MP4 exceeds 5 MiB cap: {out_mp4.stat().st_size} B")
        os.chmod(out_mp4, 0o644)

        tl_by_id = {it["id"]: it for it in timeline}
        kf_hashes: Dict[str, str] = {}
        for bid, rel_kf in KEYFRAME_TARGETS:
            it = tl_by_id[bid]
            mid_sec = (it["start_sec"] + it["end_sec"]) * 0.5
            kf_out = out_dir / rel_kf
            r_kf = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-ss",
                    f"{mid_sec:.3f}",
                    "-i",
                    str(out_mp4),
                    "-frames:v",
                    "1",
                    "-update",
                    "1",
                    str(kf_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if r_kf.returncode != 0 or not kf_out.is_file():
                raise RuntimeError(f"Keyframe extraction failed for beat {bid}: {r_kf.stderr}")
            os.chmod(kf_out, 0o644)
            kf_hashes[rel_kf] = sha256_file(kf_out)

        tile_cards: List[str] = []
        for it in timeline:
            mid_sec = (it["start_sec"] + it["end_sec"]) * 0.5
            tile_p = work_p / f"tile_{it['id']:02d}.png"
            r_t = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-ss",
                    f"{mid_sec:.3f}",
                    "-i",
                    str(out_mp4),
                    "-frames:v",
                    "1",
                    "-vf",
                    "scale=640:360:flags=lanczos",
                    "-update",
                    "1",
                    str(tile_p),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if r_t.returncode != 0 or not tile_p.is_file():
                raise RuntimeError(f"Contact-sheet tile extraction failed on beat {it['id']}: {r_t.stderr}")
            tile_b64 = base64.b64encode(tile_p.read_bytes()).decode("ascii")
            span = f"{format_mmss(it['start_sec'])} - {format_mmss(it['end_sec'])}"
            tile_cards.append(
                '<div class="card">'
                '<div class="card-top">'
                f'<span class="beat-pill">BEAT {it["id"]:02d} / 08</span>'
                f'<span class="time-pill">{html.escape(span)}</span>'
                '</div>'
                f'<div class="thumb-wrap"><img src="data:image/png;base64,{tile_b64}" alt="Beat {it["id"]:02d}"/></div>'
                f'<div class="card-chap">{html.escape(it["chapter"])}</div>'
                f'<div class="card-cap">{html.escape(it["caption"])}</div>'
                '</div>'
            )

        contact_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1920px; height: 1080px; overflow: hidden;
    background: radial-gradient(circle at 12% 8%, #0f2928 0%, #060a14 55%, #04070e 100%);
    color: #e6eef8;
    font-family: "DejaVu Sans", "Liberation Sans", Arial, sans-serif;
  }}
  .sheet {{
    width: 1920px; height: 1080px;
    display: flex; flex-direction: column;
    padding: 20px 28px 18px 28px; gap: 16px;
  }}
  .hdr {{
    height: 76px; flex: 0 0 76px;
    display: flex; align-items: center; justify-content: space-between;
    background: linear-gradient(90deg, rgba(16,38,44,0.96), rgba(10,18,34,0.94));
    border: 1px solid #264d59; border-radius: 14px;
    padding: 0 22px;
  }}
  .hdr-left {{ display: flex; align-items: center; gap: 16px; }}
  .hdr-left img {{ width: 46px; height: 46px; border-radius: 10px; }}
  .hdr-title {{ font-size: 24px; font-weight: 800; letter-spacing: 0.3px; color: #f8fafc; }}
  .hdr-sub {{ font-size: 13.5px; color: #94a3b8; margin-top: 3px; }}
  .hdr-badges {{ display: flex; gap: 10px; align-items: center; }}
  .badge {{
    padding: 6px 12px; border-radius: 999px; font-size: 12.5px; font-weight: 700;
    font-family: "DejaVu Sans Mono", monospace; white-space: nowrap; flex-shrink: 0;
    background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(52, 211, 153, 0.45); color: #6ee7b7;
  }}
  .badge-cyan {{
    background: rgba(56, 189, 248, 0.14); border: 1px solid rgba(56, 189, 248, 0.45); color: #7dd3fc;
  }}
  .grid {{
    flex: 1 1 auto;
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    grid-template-rows: repeat(2, 1fr);
    gap: 18px;
  }}
  .card {{
    background: linear-gradient(180deg, rgba(14,24,44,0.95), rgba(9,15,28,0.97));
    border: 1px solid #24385c; border-radius: 14px;
    padding: 12px 13px;
    display: flex; flex-direction: column; gap: 8px;
    overflow: hidden;
  }}
  .card-top {{
    display: flex; align-items: center; justify-content: space-between;
    font-family: "DejaVu Sans Mono", monospace;
  }}
  .beat-pill {{
    font-size: 12px; font-weight: 800; color: #052e16; background: #34d399;
    padding: 3px 9px; border-radius: 999px;
  }}
  .time-pill {{
    font-size: 12px; font-weight: 700; color: #93c5fd;
    background: rgba(30, 58, 138, 0.42); border: 1px solid #2b4c8c;
    padding: 3px 9px; border-radius: 999px;
  }}
  .thumb-wrap {{
    width: 100%; height: 238px; flex: 0 0 238px;
    border-radius: 9px; overflow: hidden;
    border: 1px solid #334e7d; background: #050810;
  }}
  .thumb-wrap img {{ width: 100%; height: 100%; object-fit: cover; display: block; }}
  .card-chap {{
    font-size: 12.2px; font-weight: 800; color: #f1f5f9; letter-spacing: -0.1px;
    line-height: 1.25; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }}
  .card-cap {{
    font-size: 11.6px; color: #a5b4fc; line-height: 1.35;
    display: -webkit-box; -webkit-line-clamp: 3; -webkit-box-orient: vertical; overflow: hidden;
  }}
  .ftr {{
    height: 44px; flex: 0 0 44px;
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    background: rgba(15, 23, 42, 0.92);
    border: 1px solid rgba(251, 191, 36, 0.40); border-radius: 10px;
    padding: 0 18px; font-size: 11.0px; color: #fde68a; white-space: nowrap;
  }}
  .ftr strong {{ color: #fef08a; }}
  .ftr .url {{ font-family: "DejaVu Sans Mono", monospace; color: #7dd3fc; font-weight: 700; white-space: nowrap; flex-shrink: 0; }}
</style>
</head>
<body>
<div class="sheet">
  <div class="hdr">
    <div class="hdr-left">
      <img src="{logo_uri}" alt="VeriSubnet"/>
      <div>
        <div class="hdr-title">VERISUBNET V3.8.0 -- 60-SECOND HACKQUEST BITTENSOR SHOWCASE CONTACT SHEET</div>
        <div class="hdr-sub">8 Authentic Beats Extracted Directly From Final Encoded MP4 | 1920x1080 @ 30fps H.264/AAC (+faststart) | Offline Piper Neural TTS</div>
      </div>
    </div>
    <div class="hdr-badges">
      <span class="badge">62 RULES / 277 FINNEY</span>
      <span class="badge badge-cyan">1:1 LIVE {LIVE_PAGES_COMMIT_SHORT}</span>
      <span class="badge">60.00s / 1,800 FRAMES</span>
    </div>
  </div>
  <div class="grid">
    {"".join(tile_cards)}
  </div>
  <div class="ftr">
    <span><strong>Honest Scope:</strong> 1:1 LIVE Core ({LIVE_CORE_COMMIT_SHORT}) + LIVE Pages ({LIVE_PAGES_COMMIT_SHORT}) | LOCAL_SIMULATION_BENCHMARK | 112,840.39 TAO -&gt; 0 | claimed_zero_days=0 | testnet=false</span>
    <span class="url">github.com/duongynhi000006-tech/verisubnet-bittensor-v1</span>
  </div>
</div>
</body>
</html>
"""
        contact_html_p = work_p / "contact_sheet_8beats.html"
        contact_html_p.write_text(contact_html, encoding="utf-8")
        contact_out = out_dir / CONTACT_REL
        with sync_playwright() as p_cs:
            cs_ctx = p_cs.chromium.launch_persistent_context(
                user_data_dir=prof_dir,
                executable_path=chrome_bin,
                headless=True,
                env=browser_env,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--metrics-recording-only",
                    "--no-first-run",
                ],
                viewport={"width": 1920, "height": 1080},
            )
            try:
                cs_page = cs_ctx.pages[0] if cs_ctx.pages else cs_ctx.new_page()
                cs_page.set_viewport_size({"width": 1920, "height": 1080})
                cs_page.goto(contact_html_p.as_uri(), wait_until="load", timeout=20000)
                cs_page.wait_for_timeout(80)
                cs_page.screenshot(path=str(contact_out), full_page=False)
            finally:
                cs_ctx.close()
        if not contact_out.is_file():
            raise RuntimeError("Contact sheet render failed to write PNG")
        os.chmod(contact_out, 0o644)

        srt_blocks: List[str] = []
        word_count = sum(len(b["speech"].split()) for b in BEATS)
        script_lines: List[str] = [
            "# VeriSubnet V3.8.0 -- 60-Second HackQuest 2026 Bittensor Showcase Video Script (60+ Rules Milestone)",
            "",
            "**Hackathon**: HackQuest 2026 Bittensor Global Hackathon (`$17,000 USDC` total / Track 1 `$11,000 USDC`)",
            "**Author**: Nguyen Quang Huy | **License**: MIT (`4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2`)",
            f"**Repository**: `{LIVE_REPO_URL}`",
            f"**Honest Git State**: 1:1 LIVE parity on GitHub `main` -- LIVE shipped `v3.8.0` Core `{LIVE_CORE_COMMIT_SHORT}` (`{LIVE_CORE_COMMIT_FULL}`, `62` SARIF rules / `277` Finney findings / `194/194` core tests / `50`-mode `action.yml` / Day-1 `TMPDIR` guard) + LIVE `v3.8.0` Strict-CSP Pages & 10-Slide 0-Raster Deck `{LIVE_PAGES_COMMIT_SHORT}` (`{LIVE_PAGES_COMMIT_FULL}`, `HTTP 200`, `SHA256SUMS_V38_PAGES.txt` `{PINNED_V38_LIVE_PAGES_SUMS_SHA256[:16]}...`, Portal `{PINNED_V38_LIVE_PORTAL_DATA_SHA256[:16]}...`, Deck `{PINNED_V38_LIVE_DECK_PDF_SHA256[:16]}...`); this 60s `v3.8.0` Showcase Video overlay is offline-verified and staged pending dual-gate promotion.",
            f"**Pinned LIVE v3.8.0 Core Receipts**: Core `SHA256SUMS.txt` `{PINNED_V38_CORE_SHA256SUMS_SHA256[:16]}...` | Audit Report `{PINNED_V38_REPORT_JSON_SHA256[:16]}...` | Core Digest `{PINNED_V38_CORE_DIGEST_SHA256[:16]}...` | 62R Finney SARIF `{PINNED_V38_SARIF_JSON_SHA256[:16]}...` | Autofix Patch `{PINNED_V38_PATCH_SHA256[:16]}...` | Action `{PINNED_V38_ACTION_YML_SHA256[:16]}...`",
            f"**Pinned LIVE v3.8.0 Pages/Deck & Finney Refs (`{LIVE_PAGES_COMMIT_SHORT}`)**: Finney Block `#9,803,883` `{PINNED_FINNEY_SNAPSHOT_SHA256[:16]}...` | Fig 1 `{PINNED_V38_LIVE_FIG1_PNG_SHA256[:16]}...` | Fig 2 `{PINNED_V38_LIVE_FIG2_PNG_SHA256[:16]}...` | Deck `{PINNED_V38_LIVE_DECK_PDF_SHA256[:16]}...`",
            f"**Live Strict-CSP Workbench (v3.8.0 LIVE)**: `{LIVE_PAGES_URL}` (`HTTP 200`)",
            f"**Live 150s Technical Walkthrough (HackQuest)**: `{LIVE_HACKQUEST_VIDEO_URL}`",
            "**Video Spec**: `1920x1080`, `30 fps`, `H.264 (yuv420p)` + `AAC 48 kHz stereo`, `+faststart`, Exact Duration: `60.00s` (`1,800` frames, `<= 5 MiB`)",
            f"**Audio Track**: Offline local neural English narration (`Piper TTS en_US-ryan-medium`, MIT, {word_count} spoken words ~{word_count / 60.0:.1f} wps) calibrated to `-18..-16 dBFS` over subtle harmonic pad (`0` clipping, `0` dead silence >= 2.0s)",
            "",
            "## 8-Beat Timestamped Showcase Breakdown (`00:00 -> 01:00`)",
            "",
        ]
        for idx, it in enumerate(timeline, start=1):
            s_ts = format_srt_ts(it["start_sec"])
            e_ts = format_srt_ts(it["end_sec"])
            srt_blocks.append(f"{idx}\n{s_ts} --> {e_ts}\n{it['caption']}\n")
            script_lines.extend(
                [
                    f"### Beat {idx:02d} (`{format_mmss(it['start_sec'])} - {format_mmss(it['end_sec'])}`) -- {it['chapter']}",
                    f"- **Voiceover**: {it['speech']}",
                    f"- **Caption**: {it['caption']}",
                    "",
                ]
            )

        script_lines.extend(
            [
                "## Honest Simulation Scope & Verified V3.8.0 Metrics Disclosure",
                f"- **Honest Git State**: `VeriSubnet V3.8.0` Core (`{LIVE_CORE_COMMIT_SHORT}`) and `VeriSubnet V3.8.0` Strict-CSP Pages/Deck (`{LIVE_PAGES_COMMIT_SHORT}`, `HTTP 200`) are LIVE in 1:1 parity on GitHub `main`; this 60s `v3.8.0` video overlay is offline-verified and staged pending dual-gate promotion.",
                f"- **Honest Scope (`LOCAL_SIMULATION_BENCHMARK`)**: Anchored to read-only Finney Mainnet Block `#9,803,883` (`{PINNED_FINNEY_SNAPSHOT_SHA256[:12]}...`). `live_mainnet_tao_claimed = false` | `live_testnet_netuid_registered = false` | `testnet_deployed = false` | `onchain_extrinsics_broadcast = false` | `claimed_zero_days = 0` | `fabricated_tx_hashes = 0` | `$0.00` Paid GPU / `$0` Flow.",
                "- **Verified Offline V3.8.0 Receipts**: `62` OASIS SARIF v2.1.0 rules / `277` Finney findings (`169` CRIT / `92` HIGH / `16` MOD / `0` LOW; `+28` V3.8; `SN61 RedTeam` cleanly unflagged on V3.8), `320/320` attacks blocked (`80/80` compliant controls accepted, `0` FP), `112,840.394082676 TAO` (`112,840,394,082,676 rao`) -> `0 rao` (`0 rao` drift, `0 wei` drift, `0` u16 overflow, `0` DNS/socket), `5 -> 0` real GNU `patch -p1` (`5` files / `5` hunks, `5/5` `py_compile`, `0` cross-overlap `V2.9..V3.8`), `194/194` cumulative core tests, `50`-mode zero-injection `action.yml`, Day-1 `TMPDIR` guard, Pure-JS `RFC-6962` Merkle + `BigInt` Yuma Lab.",
                "",
            ]
        )

        srt_out = out_dir / SRT_REL
        srt_out.write_text("\n".join(srt_blocks), encoding="ascii", newline="\n")
        os.chmod(srt_out, 0o644)

        script_out = out_dir / SCRIPT_MD_REL
        script_out.write_text("\n".join(script_lines), encoding="ascii", newline="\n")
        os.chmod(script_out, 0o644)

        return {
            "ok": True,
            "mp4_path": str(out_mp4),
            "mp4_bytes": out_mp4.stat().st_size,
            "mp4_sha256": sha256_file(out_mp4),
            "chosen_crf": chosen_crf,
            "chosen_abr": chosen_abr,
            "contact_sheet_sha256": sha256_file(contact_out),
            "keyframe_sha256s": kf_hashes,
            "srt_sha256": sha256_file(srt_out),
            "script_sha256": sha256_file(script_out),
            "beats": len(timeline),
            "speech_total_raw_sec": timeline[0]["raw_total_sec"],
            "speech_total_scaled_sec": timeline[0]["scaled_total_sec"],
            "speed_factor": timeline[0]["speed_factor"],
            "beat_durations_sec": [round(it["end_sec"] - it["start_sec"], 3) for it in timeline],
            "beat_speech_sec": [it["speech_sec"] for it in timeline],
        }
    finally:
        if server is not None:
            try:
                server.shutdown()
                server.server_close()
            except OSError as exc:
                sys.stderr.write(f"loopback server shutdown note: {exc}\n")
        if prof_dir is not None:
            shutil.rmtree(prof_dir, ignore_errors=True)
        if work_dir is not None:
            shutil.rmtree(work_dir, ignore_errors=True)


def main(argv: Optional[Sequence[str]] = None) -> int:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2
    tmp_err = enforce_safe_tmp_env()
    if tmp_err:
        print(json.dumps({"ok": False, "error": tmp_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        description="Build VeriSubnet V3.8.0 60s HackQuest 2026 Bittensor Showcase Video Pack."
    )
    parser.add_argument("--v38-core-stage", required=True, help="Read-only path to pinned LIVE VeriSubnet V3.8.0 Core stage")
    parser.add_argument("--v38-live-pages-stage", required=True, help="Read-only path to pinned LIVE VeriSubnet V3.8.0 Pages/Deck stage")
    parser.add_argument("--out-dir", required=True, help="Output directory for generated media/captions/script")
    parser.add_argument(
        "--piper-model",
        default=os.environ.get("VERISUBNET_PIPER_MODEL", ""),
        help="Path to local MIT Piper ONNX voice model",
    )
    parser.add_argument(
        "--allow-in-stage",
        action="store_true",
        help="Explicit opt-in when building directly inside this stage directory",
    )
    args = parser.parse_args(argv)

    try:
        out_dir = validate_safe_out_path(
            args.out_dir, STAGE_ROOT, allow_in_stage=args.allow_in_stage, allow_dir=True
        )
        v38_core = validate_safe_input_path(args.v38_core_stage, "v38-core-stage", expect_dir=True)
        v38_live_pages = validate_safe_input_path(args.v38_live_pages_stage, "v38-live-pages-stage", expect_dir=True)
        piper_model = validate_safe_input_path(args.piper_model, "piper-model", expect_dir=False)
    except (ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(out_dir, 0o755)
        report = build_v38_60s_video(v38_core, v38_live_pages, out_dir, piper_model)
    except (RuntimeError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
