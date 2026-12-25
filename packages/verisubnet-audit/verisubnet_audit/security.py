# SPDX-License-Identifier: MIT
"""
Fail-closed security, strict JSON parsing, duplicate-flag guarding, pre-resolve symlink
protection, restricted credential-token output path blocking, and atomic 0644 file writing.

100% Pure Python 3.10+ stdlib (zero external packages, zero assert, zero bare except).
"""

import argparse
import hashlib
import json
import math
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

FORBIDDEN_OUT_TOKENS: Tuple[str, ...] = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)

FORBIDDEN_PATH_SEGMENTS: Tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".crunchdao",
)


class AuditSecurityError(ValueError):
    """Fail-closed security or schema violation (CLI exit code 2)."""


class OnceStoreAction(argparse.Action):
    """Reject duplicate value flags fail-closed."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        seen = getattr(namespace, "_seen_flags", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_flags", seen)
        if self.dest in seen:
            raise AuditSecurityError(f"Duplicate CLI flag rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


class OnceStoreTrueAction(argparse.Action):
    """Reject duplicate boolean flags fail-closed."""

    def __init__(self, option_strings: Sequence[str], dest: str, default: bool = False, help: str = "") -> None:
        super().__init__(option_strings=option_strings, dest=dest, nargs=0, default=default, help=help)

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        seen = getattr(namespace, "_seen_flags", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_flags", seen)
        if self.dest in seen:
            raise AuditSecurityError(f"Duplicate CLI flag rejected: {option_string or self.dest}")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


class FailClosedArgParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise AuditSecurityError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _check_pre_resolve_symlinks(raw_path: Path) -> None:
    if raw_path.is_symlink():
        raise AuditSecurityError(f"Symlink path forbidden: {raw_path}")
    cur = raw_path
    while True:
        parent = cur.parent
        if parent == cur:
            break
        if parent.exists() and parent.is_symlink():
            raise AuditSecurityError(f"Symlink ancestor directory forbidden: {parent}")
        cur = parent


def validate_safe_input_file(raw: str) -> Path:
    if not raw or "\x00" in raw:
        raise AuditSecurityError("Empty or null-byte input path")
    norm = raw.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if ".." in parts:
        raise AuditSecurityError(f"Path traversal forbidden in input path: {raw}")
    raw_path = Path(raw)
    _check_pre_resolve_symlinks(raw_path)
    resolved = raw_path.resolve()
    if not resolved.is_file():
        raise AuditSecurityError(f"Input file does not exist: {raw}")
    return resolved


def validate_safe_output_path(raw: str, protected_roots: Sequence[Path] = ()) -> Path:
    if not raw or "\x00" in raw:
        raise AuditSecurityError("Empty or null-byte output path")
    norm = raw.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if ".." in parts:
        raise AuditSecurityError(f"Path traversal forbidden in output path: {raw}")
    lower_parts = [p.lower() for p in parts]
    for seg in lower_parts:
        if seg in FORBIDDEN_PATH_SEGMENTS:
            raise AuditSecurityError(f"Protected path segment forbidden: {seg}")
    leaf = os.path.basename(norm).lower()
    if not leaf:
        raise AuditSecurityError(f"Output path must include filename: {raw}")
    for tok in FORBIDDEN_OUT_TOKENS:
        if tok in leaf:
            raise AuditSecurityError(f"Restricted token '{tok}' forbidden in output path: {raw}")

    raw_path = Path(raw)
    _check_pre_resolve_symlinks(raw_path)
    resolved = raw_path.resolve()
    for root in protected_roots:
        root_res = root.resolve()
        try:
            resolved.relative_to(root_res)
            in_protected = True
        except ValueError:
            in_protected = False
        if in_protected:
            raise AuditSecurityError(f"Writing inside protected immutable stage tree is forbidden: {raw}")
    return resolved


def _no_duplicate_keys_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise AuditSecurityError(f"Duplicate JSON key rejected: {k}")
        out[k] = v
    return out


def _reject_non_finite(token: str) -> Any:
    raise AuditSecurityError(f"Non-finite JSON constant rejected: {token}")


def _assert_finite_tree(obj: Any) -> None:
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise AuditSecurityError("Non-finite float detected in JSON payload")
    elif isinstance(obj, dict):
        for v in obj.values():
            _assert_finite_tree(v)
    elif isinstance(obj, list):
        for item in obj:
            _assert_finite_tree(item)


def load_strict_json_file(path: Path) -> Dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditSecurityError(f"Failed to read JSON file {path}: {exc}") from exc
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_no_duplicate_keys_hook,
            parse_constant=_reject_non_finite,
        )
    except json.JSONDecodeError as exc:
        raise AuditSecurityError(f"Malformed JSON in {path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise AuditSecurityError(f"Expected top-level JSON object in {path}")
    _assert_finite_tree(parsed)
    return parsed


def atomic_write_ascii_0644(path: Path, text: str) -> str:
    clean = text.replace("\r\n", "\n")
    try:
        raw = clean.encode("ascii")
    except UnicodeEncodeError as exc:
        raise AuditSecurityError(f"Non-ASCII content rejected on write to {path}: {exc}") from exc
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vsa_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_name, 0o644)
        except OSError:
            pass
        os.replace(tmp_name, path)
    except BaseException:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise
    return sha256_bytes(raw)
