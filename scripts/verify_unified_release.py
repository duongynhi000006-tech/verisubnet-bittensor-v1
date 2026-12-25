#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2.2 -- Fail-Closed Clean-Room Unified GitHub Release Auditor.

Zero external dependencies (Python 3 standard library only):
  1. Verifies all 35 verbatim SHA-256 pins across all 4 sealed upstream stages
     (V2.0 core subnet, V2.1 Explorer/Preflight, V2.1 300-DPI Media Pack, V2.2 Live Yuma Scanner).
  2. Enforces strict PAT-scope safety: ZERO .github/ directory or .github/workflows/* files;
     validates ci/verisubnet-ci.yml (contents:read, 0 ${{ in run:, 0 eval).
  3. Verifies Strict-CSP zero-CDN parity across docs/index.html, docs/yuma-scanner.html,
     docs/_headers, and docs/.nojekyll.
  4. Verifies PNG signatures, IHDR dimensions, and 300-DPI pHYs metadata across docs/media/*.png,
     plus README.md figure embeds and BOTH live GitHub Pages URLs.
  5. Verifies cross-stage JSON/Markdown/HTML provenance and Honest Deployment Disclosure parity.
  6. Enforces zero symlinks, zero __pycache__/.pyc, zero AST asserts/bare-excepts,
     Pure-ASCII LF & OPSEC hygiene, and 100% SHA256SUMS.txt coverage.
  7. Strictly read-only by default; optional --out-json enforces INC-01 & stage-write lock (rc=2).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import ast
import hashlib
import json
import os
import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent

CSP_POLICY = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'none';"
)

LIVE_PAGES_EXPLORER_URL = "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/"
LIVE_PAGES_SCANNER_URL = "https://duongynhi000006-tech.github.io/verisubnet-bittensor-v1/yuma-scanner.html"

SENSITIVE_PATH_TOKENS = (
    "kaggle",
    "token",
    "secret",
    "key",
    "env",
    "cred",
    "passwd",
    ".ssh",
    ".gnupg",
    ".aws",
    ".crunchdao",
)

VERBATIM_UPSTREAM_PINS: Dict[str, str] = {
    # V2.0 core subnet & multi-process TCP neurons (18 files)
    "requirements.txt": "be678a3b1ebf2b9ccaaf28f44890be4726f9ff4071f7c619dc354834b42ec13c",
    "verisubnet/__init__.py": "35b34c8708eab18762b9284195357e6caff82d40e296d7a1dc25b68b0630faed",
    "verisubnet/cli.py": "3e96c94e3d6fd9768ae73f941b18b82d046c1d93338ebe750759035bab2f83c5",
    "verisubnet/crypto.py": "e9b1678b2b3c9ffabad88e37879eb82d9dfaf28dbb4c9a026a7644abc4928ea3",
    "verisubnet/explorer.py": "2136c036e68d566e7a694509bb82db12d5ebfa6574a54bf7273096f18c5c7ffe",
    "verisubnet/merkle_log.py": "8a7f9058fdf50af4da429baed56adc7efe10de913cdf6de2de2f8bf227c01cc1",
    "verisubnet/neural_poi.py": "3f0815c3ad5c9bb6e170b58d052e9ec23a45b8cd57f135db3d444d51ed0a40cb",
    "verisubnet/protocol.py": "e16b92e795c471bb02dedd91e1c1b9c7858a89167dfaed7a81e48037005e69ce",
    "verisubnet/subtensor_rpc.py": "c65942235a2fa2c6a85d00e6cbf93ed21d27af7558bd1ea4b185c682a4d33deb",
    "verisubnet/yuma_consensus.py": "8d5079b528e3ef894bcab1f8823b0a0e80e147cac2194ee6447643a4793e01fa",
    "neurons/__init__.py": "22b3692263e07f49d7cdb93a1ec6a6ded61b864f160a57f041f9d0b5505211dd",
    "neurons/miner.py": "0688b4b9a7f8cee3f12d4d012d2076e3f0b019d9768cd737317bfc71ee3650c7",
    "neurons/validator.py": "23687778ffbe3bdaa509fba10ff072c158064ee54b1da33f1a3215e4f54b8d07",
    "scripts/deploy_testnet_subnet.sh": "1a4689c6e58a0d4bb8a74a4ff324b8215e3436d2f7bb29bd57e48b9136abb7c2",
    "scripts/run_local_testnet_demo.sh": "049a31ccf32149104f9467258ec07ea4e4de6c656cfb8ae9d7ab943d286f2d67",
    "artifacts/verisubnet_v2_verification_report.json": "d0b8a79b66578a0d5e829050d0b99196a84fbe69060943851ee30ba0ee94eb4b",
    "artifacts/testnet_rpc_receipt.json": "590b4a73223b9b100278c6f0549b969060668ee32188e91860ef345a30f82581",
    "tests/test_verisubnet_v2.py": "0c994572ac8b492e88f9a2d4eff4023ac1d09beb39e0b6463be48792dd9536c1",
    # V2.1 Interactive Explorer & Testnet Preflight (8 files)
    "LICENSE": "4955bfca05c1d5a41ac0aa44b0b488bf29a5e938b709e2c3e9bab55d02edb0c2",
    "verisubnet_v21_explorer_builder.py": "be2bf64d77ac8dbd593f2331d5751ba7b34a7b07729587e4de6174b403e7835f",
    "testnet_preflight_verifier.py": "3eceed0ae0ba2b9d8dd1e094fa51b86b1c6ea5ade59d9f4ea78fac66298589d7",
    "register_testnet_netuid.sh": "2c5c6db0ff7561f83465d4e15c3e93a3762809c59864caa969fa369a16bb8e7e",
    "artifacts/v2_pinned_manifest.json": "a8185c701eeb24004c37397e3dbaaf6e9b38727029ea9136f719d8cec56a2f39",
    "docs/.nojekyll": "a23db711da880a3209161a05d9868c90505adb3d63ea77e58cbdb9af736301b7",
    "docs/_headers": "f6bba61a0fc2100e63921e66b48f331f448eca3b367adc47aabdab2ec07b5b69",
    "docs/index.html": "510d8bcc38da4539454aa761df1430fa6b2ebcfc66726d3f58c3de31287d2714",
    # V2.1 Judge Media Pack (4 PNGs)
    "docs/media/cover_verisubnet_v21_1920x1080.png": "2ee43c654f34240816e6d53fc7c3223718c6cd67e15225c37b982896f15d30ca",
    "docs/media/fig1_verisubnet_v21_poi_architecture_and_latency_300dpi.png": "970aa17430905e160cf069c4b7bfce76e21331eed52b788f104c795d54086f1a",
    "docs/media/fig2_verisubnet_v21_antirelay_attack_matrix_300dpi.png": "c62747503e4d4ff0d4bb09a83b45d74a203ea901f4d3a85b42b76ca29b8a6d6a",
    "docs/media/fig3_verisubnet_v21_bigint_yuma_and_disclosure_300dpi.png": "d8e31d33c2a3e92bbdb189e2a4e3958b8ca8b8f3207bf0d5a998945c9f06e696",
    # V2.2 Live Opentensor Yuma Scanner (5 files)
    "verisubnet_live_yuma_scanner.py": "06537769dec650d1d021753952b169dd64f84a15518526ca8dc1ada505a073a8",
    "artifacts/live_opentensor_yuma_audit_snapshot.json": "0bfb52dd8dab22f5ddf255eca36dc98b6d995939c22c69b61852e587214f102f",
    "artifacts/LIVE_OPENTENSOR_YUMA_AUDIT_REPORT.md": "e348e5a204cba5cc1d56df645390821d1c363e1077fb71556936d6e89d2efa9f",
    "docs/yuma-scanner.html": "9bde7a901d0844a19332fdfdc773d06b3eb68f0c68bbc23e7e080cd644a763bd",
    "tests/test_verisubnet_v22_yuma_scanner.py": "6b3aabb02a26ca3a587fa370ffe276b5979a98f1f5810fad54dea9cc0d85b7eb",
}

EXPECTED_PNG_SPECS: Dict[str, Tuple[int, int, Optional[Tuple[int, int, int]]]] = {
    "docs/media/cover_verisubnet_v21_1920x1080.png": (1920, 1080, None),
    "docs/media/fig1_verisubnet_v21_poi_architecture_and_latency_300dpi.png": (3600, 2100, (11811, 11811, 1)),
    "docs/media/fig2_verisubnet_v21_antirelay_attack_matrix_300dpi.png": (3600, 2100, (11811, 11811, 1)),
    "docs/media/fig3_verisubnet_v21_bigint_yuma_and_disclosure_300dpi.png": (3600, 2100, (11811, 11811, 1)),
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def validate_safe_output_path(
    raw_path: str, forbidden_roots: Optional[Sequence[Path]] = None
) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Output path must be a non-empty string")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise ValueError("Output path contains forbidden control characters")
    p = Path(raw_path)
    if ".." in p.parts:
        raise ValueError(f"Path traversal blocked: {raw_path}")
    lower_parts = [part.lower() for part in p.parts]
    for tok in SENSITIVE_PATH_TOKENS:
        for seg in lower_parts:
            if tok in seg:
                raise ValueError(f"Sensitive output path segment '{tok}' blocked: {raw_path}")
    resolved = p.resolve()
    if p.exists() and p.is_symlink():
        raise ValueError(f"Symlink output target blocked: {raw_path}")
    if forbidden_roots:
        for root in forbidden_roots:
            rr = root.resolve()
            if resolved == rr or rr in resolved.parents:
                raise ValueError(f"Writes inside protected stage root blocked: {resolved}")
    return resolved


def parse_png_metadata(raw: bytes) -> Tuple[bool, Dict[str, Any]]:
    if len(raw) < 33 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return False, {"error": "Invalid PNG signature"}
    if raw[12:16] != b"IHDR":
        return False, {"error": "First PNG chunk is not IHDR"}
    width, height = struct.unpack(">II", raw[16:24])
    phys: Optional[Tuple[int, int, int]] = None
    off = 8
    while off + 8 <= len(raw):
        clen = struct.unpack(">I", raw[off : off + 4])[0]
        ctype = raw[off + 4 : off + 8]
        if ctype == b"pHYs" and clen == 9 and off + 17 <= len(raw):
            px, py, unit = struct.unpack(">IIB", raw[off + 8 : off + 17])
            phys = (px, py, unit)
            break
        if ctype == b"IEND":
            break
        off += 12 + clen
    return True, {"width": width, "height": height, "phys": phys}


def audit_ci_workflow(ci_path: Path) -> Tuple[bool, List[str], Dict[str, Any]]:
    errs: List[str] = []
    if not ci_path.is_file():
        return False, [f"Missing CI workflow: {ci_path}"], {}
    text = ci_path.read_text(encoding="ascii")
    lines = text.splitlines()
    if "permissions:" not in text or "contents: read" not in text:
        errs.append("CI workflow must declare permissions: contents: read")

    in_run = False
    run_indent = 0
    run_lines: List[Tuple[int, str]] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if in_run:
            if indent <= run_indent:
                in_run = False
            else:
                run_lines.append((idx, stripped))
                continue
        m_run = re.match(r"^(-\s+)?run:\s*(.*)$", stripped)
        if m_run:
            tail = m_run.group(2).strip()
            if tail in ("|", ">", "|-", ">-"):
                in_run = True
                run_indent = indent
            elif tail:
                run_lines.append((idx, tail))

    expr_hits: List[int] = []
    eval_hits: List[int] = []
    for lineno, cmd_line in run_lines:
        if "${{" in cmd_line:
            expr_hits.append(lineno)
        if re.search(r"(^|[;&|\s])eval(\s|$)", cmd_line):
            eval_hits.append(lineno)

    if expr_hits:
        errs.append(f"CI workflow contains expression interpolation inside run: lines {expr_hits}")
    if eval_hits:
        errs.append(f"CI workflow contains forbidden shell command on lines {eval_hits}")

    meta = {
        "run_lines_checked": len(run_lines),
        "expr_hits": expr_hits,
        "eval_hits": eval_hits,
    }
    return len(errs) == 0, errs, meta


def audit_unified_release(stage_root: Path = STAGE_ROOT) -> Tuple[bool, Dict[str, Any]]:
    root = stage_root.resolve()
    errors: List[str] = []

    # 1. Walk tree: zero .github/, zero symlinks, zero __pycache__/.pyc
    all_files: List[Path] = []
    symlinks: List[str] = []
    pyc_files: List[str] = []
    github_paths: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        for dn in list(dirnames):
            full_d = dp / dn
            rel_d = full_d.relative_to(root).as_posix()
            if full_d.is_symlink():
                symlinks.append(rel_d)
            if dn == ".github" or rel_d.startswith(".github/"):
                github_paths.append(rel_d)
            if dn == "__pycache__":
                pyc_files.append(rel_d)
        for fn in sorted(filenames):
            full_f = dp / fn
            rel_f = full_f.relative_to(root).as_posix()
            if full_f.is_symlink():
                symlinks.append(rel_f)
            if rel_f.startswith(".github/"):
                github_paths.append(rel_f)
            if fn.endswith((".pyc", ".pyo")):
                pyc_files.append(rel_f)
            all_files.append(full_f)

    if github_paths:
        errors.append(f"Forbidden .github/ path detected (PAT scope guard): {github_paths}")
    if symlinks:
        errors.append(f"Symlinks forbidden in release tree: {symlinks}")
    if pyc_files:
        errors.append(f"Bytecode artifacts forbidden in release tree: {pyc_files}")

    # 2. Verify all 35 verbatim upstream SHA-256 pins
    pin_mismatches: List[str] = []
    for rel, expected_sha in sorted(VERBATIM_UPSTREAM_PINS.items()):
        fp = root / rel
        if not fp.is_file():
            pin_mismatches.append(f"MISSING:{rel}")
            continue
        actual_sha = sha256_file(fp)
        if actual_sha != expected_sha:
            pin_mismatches.append(f"DRIFT:{rel}:{actual_sha[:12]}!={expected_sha[:12]}")
    if pin_mismatches:
        errors.append(f"Upstream verbatim pin mismatches: {pin_mismatches}")

    # 3. Verify CI workflow at ci/verisubnet-ci.yml
    ci_ok, ci_errs, ci_meta = audit_ci_workflow(root / "ci" / "verisubnet-ci.yml")
    if not ci_ok:
        errors.extend(ci_errs)

    # 4. Verify Strict-CSP & Zero-CDN parity on docs/
    for html_rel in ("docs/index.html", "docs/yuma-scanner.html"):
        hp = root / html_rel
        if not hp.is_file():
            errors.append(f"Missing HTML app: {html_rel}")
            continue
        htxt = hp.read_text(encoding="ascii")
        if CSP_POLICY not in htxt:
            errors.append(f"Strict CSP missing in {html_rel}")
        for bad_net in ("https://cdn", "unpkg.com", "jsdelivr", "fonts.googleapis", "fetch(", "XMLHttpRequest", "WebSocket("):
            if bad_net in htxt:
                errors.append(f"Forbidden external/network token '{bad_net}' in {html_rel}")
    hdr_p = root / "docs" / "_headers"
    if not hdr_p.is_file() or CSP_POLICY not in hdr_p.read_text(encoding="ascii"):
        errors.append("docs/_headers missing or CSP mismatch")
    if not (root / "docs" / ".nojekyll").is_file():
        errors.append("docs/.nojekyll missing")

    # 5. Verify PNG headers, dimensions, DPI & README links/embeds
    readme_p = root / "README.md"
    readme_txt = readme_p.read_text(encoding="ascii") if readme_p.is_file() else ""
    if not readme_txt:
        errors.append("Missing root README.md")
    else:
        for req_url in (LIVE_PAGES_EXPLORER_URL, LIVE_PAGES_SCANNER_URL):
            if req_url not in readme_txt:
                errors.append(f"README.md missing live GitHub Pages URL: {req_url}")
        for req_tok in ("#9,800,186", "83 / 128", "32767", "32768", "testnet_netuid_registered", "live_mainnet_tao_claimed"):
            if req_tok not in readme_txt:
                errors.append(f"README.md missing required technical/disclosure marker: {req_tok}")

    png_summary: Dict[str, Any] = {}
    for rel, (exp_w, exp_h, exp_phys) in sorted(EXPECTED_PNG_SPECS.items()):
        pp = root / rel
        if not pp.is_file():
            errors.append(f"Missing PNG media: {rel}")
            continue
        ok_png, meta = parse_png_metadata(pp.read_bytes())
        png_summary[rel] = meta
        if not ok_png:
            errors.append(f"Invalid PNG {rel}: {meta}")
        else:
            if (meta["width"], meta["height"]) != (exp_w, exp_h):
                errors.append(f"PNG dimension mismatch {rel}: {meta}")
            if exp_phys is not None and meta["phys"] != exp_phys:
                errors.append(f"PNG 300-DPI pHYs mismatch {rel}: {meta['phys']} != {exp_phys}")
        if readme_txt and rel not in readme_txt:
            errors.append(f"README.md missing embedded figure link: {rel}")

    # 6. Cross-stage provenance & Honest Deployment Disclosure parity
    v2_rep_p = root / "artifacts" / "verisubnet_v2_verification_report.json"
    v2_rpc_p = root / "artifacts" / "testnet_rpc_receipt.json"
    v21_man_p = root / "artifacts" / "v2_pinned_manifest.json"
    v22_snap_p = root / "artifacts" / "live_opentensor_yuma_audit_snapshot.json"
    v22_md_p = root / "artifacts" / "LIVE_OPENTENSOR_YUMA_AUDIT_REPORT.md"

    if all(p.is_file() for p in (v2_rep_p, v2_rpc_p, v21_man_p, v22_snap_p, v22_md_p)):
        v2_rep = json.loads(v2_rep_p.read_text(encoding="ascii"))
        v2_rpc = json.loads(v2_rpc_p.read_text(encoding="ascii"))
        v21_man = json.loads(v21_man_p.read_text(encoding="ascii"))
        v22_snap = json.loads(v22_snap_p.read_text(encoding="ascii"))
        v22_md = v22_md_p.read_text(encoding="ascii")

        if v21_man.get("source_report_sha256") != sha256_file(v2_rep_p):
            errors.append("v2_pinned_manifest.json source_report_sha256 mismatch")
        if v21_man.get("source_rpc_sha256") != sha256_file(v2_rpc_p):
            errors.append("v2_pinned_manifest.json source_rpc_sha256 mismatch")

        snap_sha = sha256_file(v22_snap_p)
        if snap_sha not in v22_md:
            errors.append("V2.2 snapshot SHA-256 missing from LIVE_OPENTENSOR_YUMA_AUDIT_REPORT.md")
        if snap_sha not in (root / "docs" / "yuma-scanner.html").read_text(encoding="ascii"):
            errors.append("V2.2 snapshot SHA-256 missing from docs/yuma-scanner.html")

        # Honest disclosure checks across all 4 JSONs
        for lbl, disc in (
            ("v2_report", v2_rep.get("honest_deployment_disclosure", {})),
            ("v2_rpc", v2_rpc.get("honest_deployment_disclosure", {})),
            ("v21_manifest", v21_man.get("verification_report", {}).get("honest_deployment_disclosure", {})),
            ("v22_snapshot", v22_snap.get("honest_scope_disclosure", {})),
        ):
            if disc.get("testnet_netuid_registered") is not False:
                errors.append(f"{lbl}: testnet_netuid_registered must be False")
            if disc.get("live_mainnet_tao_claimed") is not False:
                errors.append(f"{lbl}: live_mainnet_tao_claimed must be False")
        if v22_snap.get("honest_scope_disclosure", {}).get("read_only_rpc_audit") is not True:
            errors.append("v22_snapshot: read_only_rpc_audit must be True")
        census = v22_snap.get("ecosystem_census", {})
        if census.get("active_subnets_with_stake_weight") != 128:
            errors.append("v22_snapshot: expected 128 active census subnets")
        hist = census.get("nakamoto_50_histogram", {})
        if (hist.get("1"), hist.get("2"), hist.get("3")) != (83, 44, 1):
            errors.append(f"v22_snapshot: unexpected census histogram {hist}")
        rts = v22_snap.get("risk_tier_summary", {})
        if (rts.get("CRITICAL"), rts.get("HIGH"), rts.get("MODERATE"), rts.get("LOW")) != (9, 6, 1, 0):
            errors.append(f"v22_snapshot: unexpected risk_tier_summary {rts}")
    else:
        errors.append("One or more required artifacts/ files missing")

    # 7. Pure-ASCII LF, OPSEC & AST hygiene across all files
    # Dynamic regex parts avoid triggering literal private-path false alarms in this verifier itself
    opsec_re = re.compile(
        r"gio\s+VN|CHUA\s+NOP|/" + r"opt/[a-z0-9_]+|" + chr(67) + r":\\|" + chr(68) + r":\\|" + r"160\.187\.",
        re.IGNORECASE,
    )
    ascii_bad: List[str] = []
    opsec_bad: List[str] = []
    ast_bad: Dict[str, Dict[str, int]] = {}
    py_count = 0

    for fp in sorted(all_files):
        rel = fp.relative_to(root).as_posix()
        if rel.endswith(".png"):
            continue
        raw = fp.read_bytes()
        if b"\r" in raw or b"\x00" in raw or any(b > 0x7F for b in raw):
            ascii_bad.append(rel)
            continue
        text = raw.decode("ascii")
        # Upstream verbatim test suites embed their own leak-detection regex literals
        if not rel.startswith("tests/"):
            m_leak = opsec_re.search(text)
            if m_leak:
                opsec_bad.append(f"{rel}:{m_leak.group(0)}")
        if rel.endswith(".py"):
            py_count += 1
            tree = ast.parse(text, filename=rel)
            n_assert = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert))
            n_bare = sum(1 for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler) and n.type is None)
            if n_assert or n_bare:
                ast_bad[rel] = {"asserts": n_assert, "bare_except": n_bare}

    if ascii_bad:
        errors.append(f"Non-ASCII/CR/NUL bytes found in text files: {ascii_bad}")
    if opsec_bad:
        errors.append(f"OPSEC leaks found: {opsec_bad}")
    if ast_bad:
        errors.append(f"AST hygiene violations: {ast_bad}")

    # 8. SHA256SUMS.txt full manifest coverage & exact verification
    sums_p = root / "SHA256SUMS.txt"
    sums_checked = 0
    if not sums_p.is_file():
        errors.append("Missing SHA256SUMS.txt")
    else:
        manifest_map: Dict[str, str] = {}
        for lineno, line in enumerate(sums_p.read_text(encoding="ascii").splitlines(), start=1):
            if not line.strip():
                continue
            m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
            if not m:
                errors.append(f"Malformed SHA256SUMS.txt line {lineno}: {line}")
                continue
            digest, rel_entry = m.group(1), m.group(2)
            if rel_entry.startswith("./"):
                rel_entry = rel_entry[2:]
            if rel_entry in manifest_map:
                errors.append(f"Duplicate SHA256SUMS.txt entry: {rel_entry}")
            manifest_map[rel_entry] = digest
        actual_rels = sorted(
            fp.relative_to(root).as_posix()
            for fp in all_files
            if fp.relative_to(root).as_posix() != "SHA256SUMS.txt"
        )
        manifest_rels = sorted(manifest_map.keys())
        if actual_rels != manifest_rels:
            missing_in_sums = sorted(set(actual_rels) - set(manifest_rels))
            extra_in_sums = sorted(set(manifest_rels) - set(actual_rels))
            errors.append(f"SHA256SUMS coverage mismatch: missing={missing_in_sums}, extra={extra_in_sums}")
        for rel_entry, exp_hash in sorted(manifest_map.items()):
            fp = root / rel_entry
            if fp.is_file():
                act_hash = sha256_file(fp)
                if act_hash != exp_hash:
                    errors.append(f"SHA256SUMS hash mismatch for {rel_entry}")
                else:
                    sums_checked += 1

    summary = {
        "ok": len(errors) == 0,
        "status": "UNIFIED_RELEASE_VERIFIED" if len(errors) == 0 else "UNIFIED_RELEASE_FAIL",
        "total_files": len(all_files),
        "verbatim_upstream_pins_verified": len(VERBATIM_UPSTREAM_PINS) - len(pin_mismatches),
        "verbatim_upstream_pins_expected": len(VERBATIM_UPSTREAM_PINS),
        "github_workflow_paths": len(github_paths),
        "python_files_audited": py_count,
        "sha256sums_verified": sums_checked,
        "png_media_verified": len(png_summary),
        "ci_audit": ci_meta,
        "errors": errors,
    }
    return len(errors) == 0, summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="VeriSubnet V2.2 Fail-Closed Unified Release Auditor")
    parser.add_argument("--out-json", default="", help="Optional safe temp JSON report path (outside stage root)")
    args = parser.parse_args(argv)

    try:
        out_path: Optional[Path] = None
        if args.out_json:
            out_path = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT])

        ok, summary = audit_unified_release(STAGE_ROOT)
        payload = json.dumps(summary, indent=2, sort_keys=True) + "\n"
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_p = out_path.with_suffix(out_path.suffix + ".tmp")
            tmp_p.write_text(payload, encoding="ascii", newline="\n")
            os.replace(tmp_p, out_path)

        print(payload.strip())
        return 0 if ok else 2
    except (ValueError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"AUDIT_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
