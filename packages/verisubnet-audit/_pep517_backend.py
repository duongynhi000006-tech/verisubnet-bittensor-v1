#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Zero-dependency pure-stdlib PEP 517 in-tree build backend for `verisubnet-audit`.

Builds deterministic PEP 427 wheels (`py3-none-any`) and source distributions
with zero external build-time or runtime PyPI dependencies so `pip install`
works identically on online hosts and airgapped Linux environments (Python 3.10+).
"""

import sys

sys.dont_write_bytecode = True

import base64
import hashlib
import io
import re
import tarfile
import zipfile
from pathlib import Path
from typing import Any

PKG_DIR = Path(__file__).resolve().parent
SRC_PKG = PKG_DIR / "verisubnet_audit"
DIST_NAME = "verisubnet-audit"
NORM_NAME = "verisubnet_audit"
FIXED_ZIP_TIME = (2026, 12, 25, 0, 0, 0)


def _read_version() -> str:
    pyproj = (PKG_DIR / "pyproject.toml").read_text(encoding="ascii")
    m_proj = re.search(r'(?m)^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$', pyproj)
    init_txt = (SRC_PKG / "__init__.py").read_text(encoding="ascii")
    m_init = re.search(r'(?m)^__version__\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$', init_txt)
    if not m_proj or not m_init or m_proj.group(1) != m_init.group(1):
        raise RuntimeError("Version mismatch between pyproject.toml and verisubnet_audit/__init__.py")
    return m_proj.group(1)


def _read_description() -> str:
    pyproj = (PKG_DIR / "pyproject.toml").read_text(encoding="ascii")
    m = re.search(r'(?m)^description\s*=\s*"([^"]+)"\s*$', pyproj)
    if not m:
        raise RuntimeError("Missing description in pyproject.toml")
    return m.group(1)


def _metadata_bytes(version: str) -> bytes:
    summary = _read_description()
    readme_txt = (PKG_DIR / "README.md").read_text(encoding="ascii")
    header = (
        "Metadata-Version: 2.1\n"
        f"Name: {DIST_NAME}\n"
        f"Version: {version}\n"
        f"Summary: {summary}\n"
        "License: MIT\n"
        "Requires-Python: >=3.10\n"
        "Description-Content-Type: text/markdown\n"
        "\n"
    )
    return (header + readme_txt).encode("ascii")


def _wheel_bytes() -> bytes:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: verisubnet-audit-pep517\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    ).encode("ascii")


def _entry_points_bytes() -> bytes:
    return (
        "[console_scripts]\n"
        "verisubnet-audit = verisubnet_audit.cli:main\n"
    ).encode("ascii")


def _record_line(arcname: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"{arcname},sha256={digest},{len(data)}"


def _add_zip_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_TIME)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = (0o100644 << 16)
    zf.writestr(zi, data)


def get_requires_for_build_wheel(config_settings: dict[str, Any] | None = None) -> list[str]:
    del config_settings
    return []


def get_requires_for_build_sdist(config_settings: dict[str, Any] | None = None) -> list[str]:
    del config_settings
    return []


def prepare_metadata_for_build_wheel(
    metadata_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    del config_settings
    version = _read_version()
    dist_info = f"{NORM_NAME}-{version}.dist-info"
    out_dir = Path(metadata_directory) / dist_info
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "METADATA").write_bytes(_metadata_bytes(version))
    (out_dir / "WHEEL").write_bytes(_wheel_bytes())
    (out_dir / "entry_points.txt").write_bytes(_entry_points_bytes())
    (out_dir / "LICENSE").write_bytes((PKG_DIR / "LICENSE").read_bytes())
    return dist_info


def build_wheel(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    del config_settings, metadata_directory
    version = _read_version()
    wheel_name = f"{NORM_NAME}-{version}-py3-none-any.whl"
    dist_info = f"{NORM_NAME}-{version}.dist-info"
    out_path = Path(wheel_directory) / wheel_name

    members: list[tuple[str, bytes]] = []
    for py_file in sorted(SRC_PKG.glob("*.py"), key=lambda p: p.name):
        members.append((f"{NORM_NAME}/{py_file.name}", py_file.read_bytes()))

    members.append((f"{dist_info}/LICENSE", (PKG_DIR / "LICENSE").read_bytes()))
    members.append((f"{dist_info}/METADATA", _metadata_bytes(version)))
    members.append((f"{dist_info}/WHEEL", _wheel_bytes()))
    members.append((f"{dist_info}/entry_points.txt", _entry_points_bytes()))

    record_lines = [_record_line(name, data) for name, data in members]
    record_arc = f"{dist_info}/RECORD"
    record_lines.append(f"{record_arc},,")
    record_bytes = ("\n".join(record_lines) + "\n").encode("ascii")

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, data in members:
            _add_zip_bytes(zf, arcname, data)
        _add_zip_bytes(zf, record_arc, record_bytes)

    return wheel_name


def build_sdist(
    sdist_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    del config_settings
    version = _read_version()
    root_name = f"{NORM_NAME}-{version}"
    sdist_name = f"{root_name}.tar.gz"
    out_path = Path(sdist_directory) / sdist_name

    include_files = [
        PKG_DIR / "LICENSE",
        PKG_DIR / "README.md",
        PKG_DIR / "pyproject.toml",
        PKG_DIR / "_pep517_backend.py",
    ] + sorted(SRC_PKG.glob("*.py"), key=lambda p: p.name)

    with tarfile.open(out_path, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        for src in include_files:
            rel = src.relative_to(PKG_DIR).as_posix()
            data = src.read_bytes()
            ti = tarfile.TarInfo(name=f"{root_name}/{rel}")
            ti.size = len(data)
            ti.mode = 0o644
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            tf.addfile(ti, io.BytesIO(data))

    return sdist_name
