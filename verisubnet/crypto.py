#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2 -- Cryptographic Identity, Ed25519 Neuron Signing, SS58 Hotkeys, and Path Safety.

Implements:
  - Real Ed25519 asymmetric keypairs (via cryptography.hazmat.primitives.asymmetric.ed25519)
    for Bittensor Axon/Dendrite HTTP message authentication and non-repudiation.
  - Real Substrate SS58 address encoding & checksum verification (prefix 42, BLAKE2b-512
    over b"SS58PRE" + version_byte + 32-byte public key) matching Subtensor/Bittensor format.
  - Canonical Synapse request/response signing payloads with monotonic anti-replay nonces.
  - Fail-closed output path validation blocking traversal, symlinks, and sensitive path segments.
"""

import sys

sys.dont_write_bytecode = True

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

SS58_PREFIX_BYTES = b"SS58PRE"
SUBSTRATE_SS58_FORMAT = 42
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_INDEX = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}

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

HOTKEY_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{46,50}$")


def base58_encode(raw: bytes) -> str:
    if not raw:
        return ""
    leading_zeros = 0
    for b in raw:
        if b == 0:
            leading_zeros += 1
        else:
            break
    num = int.from_bytes(raw, "big")
    chars = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    return ("1" * leading_zeros) + "".join(reversed(chars))


def base58_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise ValueError("Empty or non-string Base58 input")
    leading_ones = 0
    for ch in text:
        if ch == "1":
            leading_ones += 1
        else:
            break
    num = 0
    for ch in text:
        if ch not in BASE58_INDEX:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + BASE58_INDEX[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * leading_ones) + raw


def ss58_encode(pubkey_32: bytes, ss58_format: int = SUBSTRATE_SS58_FORMAT) -> str:
    """Encodes a 32-byte Ed25519/SR25519 public key into a valid Substrate SS58 address."""
    if not isinstance(pubkey_32, (bytes, bytearray)) or len(pubkey_32) != 32:
        raise ValueError("SS58 encoding requires a 32-byte public key")
    if not (0 <= ss58_format < 64):
        raise ValueError("Only simple SS58 format prefixes (0..63) are supported")
    payload = bytes([ss58_format]) + bytes(pubkey_32)
    checksum = hashlib.blake2b(SS58_PREFIX_BYTES + payload, digest_size=64).digest()[:2]
    return base58_encode(payload + checksum)


def ss58_decode_pubkey(address: str, expected_format: int = SUBSTRATE_SS58_FORMAT) -> bytes:
    """Decodes and checksum-verifies a Substrate SS58 address back to its 32-byte pubkey."""
    if not isinstance(address, str) or not HOTKEY_RE.match(address):
        raise ValueError(f"Invalid SS58 address format: {address!r}")
    raw = base58_decode(address)
    if len(raw) != 35:
        raise ValueError(f"Unexpected SS58 decoded length: {len(raw)} (expected 35)")
    prefix = raw[0]
    if prefix != expected_format:
        raise ValueError(f"SS58 prefix mismatch: got {prefix}, expected {expected_format}")
    body = raw[:33]
    checksum = raw[33:]
    expected_checksum = hashlib.blake2b(SS58_PREFIX_BYTES + body, digest_size=64).digest()[:2]
    if checksum != expected_checksum:
        raise ValueError("SS58 BLAKE2b checksum verification failed")
    return raw[1:33]


def is_valid_ss58(address: str, expected_format: int = SUBSTRATE_SS58_FORMAT) -> bool:
    try:
        ss58_decode_pubkey(address, expected_format=expected_format)
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class NeuronKeypair:
    """Ed25519 Bittensor neuron keypair with deterministic SS58 hotkey derivation."""

    label: str
    ss58_hotkey: str
    pubkey_hex: str
    _private_key: Ed25519PrivateKey

    @classmethod
    def from_seed_phrase(cls, seed_label: str) -> "NeuronKeypair":
        if not isinstance(seed_label, str) or not seed_label.strip():
            raise ValueError("seed_label must be a non-empty string")
        seed32 = hashlib.sha256(f"verisubnet-v2-ed25519|{seed_label}".encode("utf-8")).digest()
        priv = Ed25519PrivateKey.from_private_bytes(seed32)
        pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        hotkey = ss58_encode(pub_bytes, SUBSTRATE_SS58_FORMAT)
        return cls(
            label=seed_label,
            ss58_hotkey=hotkey,
            pubkey_hex=pub_bytes.hex(),
            _private_key=priv,
        )

    @classmethod
    def generate_ephemeral(cls, label: str = "ephemeral") -> "NeuronKeypair":
        priv = Ed25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        hotkey = ss58_encode(pub_bytes, SUBSTRATE_SS58_FORMAT)
        return cls(
            label=label,
            ss58_hotkey=hotkey,
            pubkey_hex=pub_bytes.hex(),
            _private_key=priv,
        )

    def sign_hex(self, message: bytes) -> str:
        sig = self._private_key.sign(message)
        return sig.hex()

    def public_bytes(self) -> bytes:
        return bytes.fromhex(self.pubkey_hex)

    def private_bytes_debug_forbidden(self) -> int:
        # Never expose raw private key bytes in telemetry; return length only.
        raw = self._private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        return len(raw)


def verify_ed25519_ss58(ss58_hotkey: str, message: bytes, signature_hex: str) -> bool:
    """Verifies a hex Ed25519 signature directly against a Substrate SS58 hotkey."""
    if not isinstance(signature_hex, str) or len(signature_hex) != 128:
        return False
    try:
        pub_bytes = ss58_decode_pubkey(ss58_hotkey)
        sig_bytes = bytes.fromhex(signature_hex)
        if len(sig_bytes) != 64:
            return False
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, message)
        return True
    except (ValueError, InvalidSignature):
        return False


def build_synapse_signing_message(
    direction: str,
    nonce: int,
    dendrite_hotkey: str,
    axon_hotkey: str,
    challenge_id: str,
    body_hash: str,
) -> bytes:
    """
    Constructs the canonical domain-separated byte payload signed by Dendrite (request)
    and Axon (response), mirroring Bittensor v2 header-hash signature binding.
    """
    if direction not in ("DENDRITE_REQ", "AXON_RESP"):
        raise ValueError(f"Unsupported signing direction: {direction!r}")
    payload = "|".join(
        [
            "VERISUBNET_V2_SYNAPSE",
            direction,
            str(int(nonce)),
            dendrite_hotkey,
            axon_hotkey,
            challenge_id,
            body_hash,
        ]
    )
    return payload.encode("ascii")


class NonceReplayGuard:
    """Per-sender monotonic nonce guard blocking replay attacks on Axon endpoints."""

    def __init__(self, max_tracked_senders: int = 1024) -> None:
        self._last_nonce: Dict[str, int] = {}
        self._max_tracked_senders = max_tracked_senders

    def check_and_record(self, sender_hotkey: str, nonce: int) -> Tuple[bool, str]:
        if not isinstance(nonce, int) or isinstance(nonce, bool) or nonce <= 0:
            return False, "INVALID_NONCE"
        prev = self._last_nonce.get(sender_hotkey, 0)
        if nonce <= prev:
            return False, f"REPLAY_NONCE_STALE ({nonce} <= {prev})"
        if sender_hotkey not in self._last_nonce and len(self._last_nonce) >= self._max_tracked_senders:
            oldest = next(iter(self._last_nonce))
            del self._last_nonce[oldest]
        self._last_nonce[sender_hotkey] = nonce
        return True, "OK"


def validate_safe_output_path(
    target_path: str | Path,
    forbidden_roots: Optional[Sequence[Path]] = None,
) -> Path:
    """
    Fail-closed path validator rejecting traversal, symlinks, sensitive filename tokens,
    and unintended writes inside read-only/stage directories.
    """
    raw_str = str(target_path)
    if not raw_str or "\x00" in raw_str:
        raise ValueError("Output path is empty or contains NUL byte")
    p = Path(raw_str)
    if ".." in p.parts:
        raise ValueError(f"Path traversal segment '..' rejected: {raw_str}")
    lowered_parts = [part.lower() for part in p.parts]
    for part in lowered_parts:
        for tok in SENSITIVE_PATH_TOKENS:
            if tok in part:
                raise ValueError(f"Refusing sensitive output path segment '{tok}' in {raw_str}")
    if p.exists() and p.is_symlink():
        raise ValueError(f"Refusing symlink output target: {raw_str}")
    resolved = p.resolve()
    if forbidden_roots:
        for root in forbidden_roots:
            root_res = Path(root).resolve()
            if resolved == root_res or root_res in resolved.parents:
                raise ValueError(f"Refusing write inside protected directory: {root_res}")
    return resolved


def atomic_write_text(path: Path, text: str) -> None:
    """Writes UTF-8/ASCII text atomically via sibling temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
