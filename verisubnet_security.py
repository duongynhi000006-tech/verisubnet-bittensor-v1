#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V1 (Bittensor Verifiable Inference & Anti-Collusion Subnet) -- Fail-Closed CLI/TMPDIR/
Sensitive Output Path Guards, Hotkey Synapse Authentication, Cross-Subnet NetUID & Nonce Anti-Replay,
Commit-Reveal Weights v3 (CRv3) Confidentiality & Window Verifiers, Immunity Period & Stake Floor
Guards, U16 Weight Vector Validation, and Exact 0-Rao Subtensor TAO Emission Conservation.

100% Pure Python 3.10+ stdlib (zero assert statements, zero bare except, zero control-flow jumps in finally).
"""

import sys

sys.dont_write_bytecode = True

import hashlib
import hmac
import json
import os
import pathlib
import tempfile
from typing import Any, Dict, List, Mapping, Sequence, Set, Tuple

FORBIDDEN_PATH_TOKENS: Tuple[str, ...] = (
    "kaggle",
    "token",
    "secret",
    "key",
    "env",
    "cred",
    "passwd",
)

FORBIDDEN_CRV3_PRE_REVEAL_KEYS: Tuple[str, ...] = (
    "plaintext_weights",
    "raw_weights",
    "reveal_salt",
    "secret_weights",
    "unmasked_uids",
    "weights_u16",
)

VERISUBNET_DEFAULT_NETUID = 42
SUBTENSOR_TEMPO_BLOCKS = 360
RAO_PER_TAO = 1_000_000_000
U16_MAX = 65_535
BPS_DENOMINATOR = 10_000

OWNER_CUT_BPS = 1_800
VALIDATOR_DIVIDENDS_BPS = 4_100
MINER_INCENTIVES_BPS = 4_100

MIN_VALIDATOR_PERMIT_STAKE_RAO = 1_000 * RAO_PER_TAO
DEFAULT_IMMUNITY_PERIOD_BLOCKS = 720
CRV3_REVEAL_DELAY_TEMPOS = 1
CRV3_MAX_REVEAL_WINDOW_TEMPOS = 2
KAPPA_U16 = 32_768
LIQUID_ALPHA_LOW_BPS = 7_000
LIQUID_ALPHA_HIGH_BPS = 9_000

HEX64_CHARS = frozenset("0123456789abcdef")


def is_hex64_str(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in HEX64_CHARS for c in val)


def fail_closed(message: str) -> int:
    sys.stderr.write(json.dumps({"ok": False, "error": str(message)}, sort_keys=True) + "\n")
    return 2


def check_no_symlink_chain(path_obj: pathlib.Path) -> None:
    cur = path_obj
    while True:
        if os.path.islink(str(cur)):
            raise ValueError(f"Symlink component rejected: {cur}")
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def validate_env_tmpdirs(stage_dir: pathlib.Path) -> None:
    stage_res = stage_dir.resolve()
    for var_name in ("TMPDIR", "TMP", "TEMP"):
        val = os.environ.get(var_name)
        if not val:
            continue
        if "\x00" in val:
            raise ValueError(f"{var_name} contains NUL byte")
        if ".." in pathlib.PurePath(str(val)).parts:
            raise ValueError(f"{var_name} parent traversal rejected")
        tmp_p = pathlib.Path(val)
        check_no_symlink_chain(tmp_p)
        tmp_res = tmp_p.resolve(strict=False)
        if tmp_res == stage_res or stage_res in tmp_res.parents:
            raise ValueError(f"{var_name} must not overlap immutable stage directory")
        if not tmp_p.exists() or not tmp_p.is_dir():
            raise ValueError(f"{var_name} does not exist or is not a directory")
        st_mode = tmp_p.stat().st_mode
        if (st_mode & 0o222) == 0 or not os.access(str(tmp_p), os.W_OK | os.X_OK):
            raise ValueError(f"{var_name} is not writable")


def validate_safe_out_dir(raw_path: str, stage_dir: pathlib.Path) -> pathlib.Path:
    if raw_path is None:
        raise ValueError("Missing output directory path")
    s = str(raw_path)
    if "\x00" in s or not s.strip():
        raise ValueError("Empty or NUL-containing output path rejected")
    low = s.lower()
    for forbidden in FORBIDDEN_PATH_TOKENS:
        if forbidden in low:
            raise ValueError(f"Forbidden sensitive path segment {forbidden!r} rejected")
    pure = pathlib.PurePath(s)
    if ".." in pure.parts:
        raise ValueError("Parent traversal '..' rejected in output path")
    p = pathlib.Path(s)
    if not p.is_absolute():
        p = pathlib.Path.cwd() / p
    check_no_symlink_chain(p)
    resolved = p.resolve(strict=False)
    stage_res = stage_dir.resolve()
    if resolved == stage_res or stage_res in resolved.parents:
        raise ValueError("Refusing to write inside immutable stage directory")
    return resolved


def validate_safe_input_file(raw_path: str) -> pathlib.Path:
    if raw_path is None or not str(raw_path).strip() or "\x00" in str(raw_path):
        raise ValueError("Invalid report input path")
    s = str(raw_path)
    if ".." in pathlib.PurePath(s).parts:
        raise ValueError("Parent traversal '..' rejected in input path")
    p = pathlib.Path(s)
    if not p.is_absolute():
        p = pathlib.Path.cwd() / p
    check_no_symlink_chain(p)
    if not p.exists() or not p.is_file():
        raise ValueError(f"Input report file not found: {p}")
    return p.resolve()


def preprobe_writable_out_dir_and_targets(
    out_dir: pathlib.Path, target_names: Sequence[str]
) -> List[pathlib.Path]:
    check_no_symlink_chain(out_dir)
    anc = out_dir
    while not anc.exists():
        parent = anc.parent
        if parent == anc:
            break
        anc = parent
    if not anc.exists() or not anc.is_dir():
        raise ValueError(f"Output ancestor does not exist or is not a directory: {anc}")
    anc_mode = anc.stat().st_mode
    if (anc_mode & 0o222) == 0 or not os.access(str(anc), os.W_OK | os.X_OK):
        raise ValueError(f"Output ancestor is read-only: {anc}")

    if out_dir.exists():
        if not out_dir.is_dir():
            raise ValueError("Output path exists and is not a directory")
        dir_mode = out_dir.stat().st_mode
        if (dir_mode & 0o222) == 0 or not os.access(str(out_dir), os.W_OK | os.X_OK):
            raise ValueError("Output directory is read-only")
        for tname in target_names:
            target = out_dir / tname
            if os.path.islink(str(target)):
                raise ValueError(f"Output target file is a symlink: {tname}")
            if target.exists():
                if not target.is_file():
                    raise ValueError(f"Output target exists and is not a regular file: {tname}")
                t_mode = target.stat().st_mode
                if (t_mode & 0o222) == 0 or not os.access(str(target), os.W_OK):
                    raise ValueError(f"Pre-existing target file is read-only (0o444): {tname}")
    return [out_dir / tname for tname in target_names]


def ensure_out_dir_0755(out_dir: pathlib.Path) -> None:
    if not out_dir.exists():
        missing = []
        cur = out_dir
        while not cur.exists():
            missing.append(cur)
            parent = cur.parent
            if parent == cur:
                break
            cur = parent
        for node in reversed(missing):
            os.mkdir(str(node), 0o755)
            os.chmod(str(node), 0o755)


def atomic_write_ascii_0644(target: pathlib.Path, content: str) -> pathlib.Path:
    raw = content.encode("ascii")
    if b"\r" in raw:
        raise ValueError("CR byte forbidden in atomic ASCII writer")
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_bt1_", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, str(target))
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


def materialize_out_dir_and_write_json(
    out_dir: pathlib.Path, target_name: str, payload: Dict[str, Any]
) -> pathlib.Path:
    targets = preprobe_writable_out_dir_and_targets(out_dir, (target_name,))
    ensure_out_dir_0755(out_dir)
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    return atomic_write_ascii_0644(targets[0], text)


def sign_hotkey_synapse_payload(
    netuid: int,
    sender_hotkey: str,
    receiver_hotkey: str,
    nonce: int,
    body_digest_hex: str,
    hotkey_secret_hex: str,
) -> str:
    if netuid <= 0 or nonce <= 0 or not sender_hotkey or not receiver_hotkey:
        raise ValueError("INVALID_SYNAPSE_HEADER")
    if not is_hex64_str(body_digest_hex) or not is_hex64_str(hotkey_secret_hex):
        raise ValueError("INVALID_SYNAPSE_HEX64")
    msg = (
        f"VERISUBNET_V1_SYNAPSE_AUTH|{netuid}|{sender_hotkey}|"
        f"{receiver_hotkey}|{nonce}|{body_digest_hex}"
    ).encode("ascii")
    return hmac.new(bytes.fromhex(hotkey_secret_hex), msg, hashlib.sha256).hexdigest()


def verify_hotkey_synapse_envelope(
    expected_netuid: int,
    envelope: Mapping[str, Any],
    hotkey_secrets_map: Mapping[str, str],
    seen_nonces: Set[Tuple[str, int]],
) -> None:
    if not isinstance(envelope, Mapping):
        raise ValueError("INVALID_SYNAPSE_ENVELOPE")
    pkt_netuid = int(envelope.get("netuid", -1))
    if pkt_netuid != expected_netuid:
        raise ValueError(f"CROSS_SUBNET_NETUID_REPLAY_BLOCKED:{pkt_netuid}!={expected_netuid}")
    sender = str(envelope.get("sender_hotkey", ""))
    receiver = str(envelope.get("receiver_hotkey", ""))
    nonce = int(envelope.get("nonce", -1))
    body_dig = str(envelope.get("body_digest_hex", ""))
    sig_hex = str(envelope.get("signature_hex", ""))

    if not sender or not receiver or nonce <= 0:
        raise ValueError("INVALID_SYNAPSE_HEADER")
    secret = hotkey_secrets_map.get(sender, "")
    if not is_hex64_str(secret) or not is_hex64_str(sig_hex) or not is_hex64_str(body_dig):
        raise ValueError("HOTKEY_SPOOFED_OR_UNKNOWN_SIGNATURE")

    exp_sig = sign_hotkey_synapse_payload(
        expected_netuid, sender, receiver, nonce, body_dig, secret
    )
    if not hmac.compare_digest(sig_hex, exp_sig):
        raise ValueError("HOTKEY_SPOOFED_OR_UNKNOWN_SIGNATURE")

    nonce_key = (sender, nonce)
    if nonce_key in seen_nonces:
        raise ValueError(f"SYNAPSE_NONCE_REPLAY_BLOCKED:{sender}:{nonce}")
    seen_nonces.add(nonce_key)


def validate_u16_weight_vector(
    miner_uids: Sequence[int], weights_u16: Sequence[int], max_uid_exclusive: int
) -> None:
    if len(miner_uids) == 0 or len(miner_uids) != len(weights_u16):
        raise ValueError("U16_WEIGHT_VECTOR_LENGTH_MISMATCH")
    if len(set(miner_uids)) != len(miner_uids):
        raise ValueError("U16_WEIGHT_DUPLICATE_MINER_UID")
    total_pos = 0
    for uid, w in zip(miner_uids, weights_u16):
        if isinstance(uid, bool) or not isinstance(uid, int) or not (0 <= uid < max_uid_exclusive):
            raise ValueError(f"U16_WEIGHT_UID_OUT_OF_RANGE:{uid}")
        if isinstance(w, bool) or not isinstance(w, int) or not (0 <= w <= U16_MAX):
            raise ValueError(f"U16_WEIGHT_VALUE_OUT_OF_BOUNDS:{w}")
        total_pos += w
    if total_pos <= 0:
        raise ValueError("U16_WEIGHT_ALL_ZERO_VECTOR_REJECTED")


def verify_validator_stake_permit(stake_rao: int) -> None:
    if isinstance(stake_rao, bool) or not isinstance(stake_rao, int):
        raise ValueError("INVALID_STAKE_RAO")
    if stake_rao < MIN_VALIDATOR_PERMIT_STAKE_RAO:
        raise ValueError(
            f"SUB_MINIMUM_VALIDATOR_STAKE_REJECTED:{stake_rao}<{MIN_VALIDATOR_PERMIT_STAKE_RAO}"
        )


def compute_crv3_weight_commitment(
    netuid: int,
    commit_tempo: int,
    validator_hotkey: str,
    miner_uids: Sequence[int],
    weights_u16: Sequence[int],
    reveal_salt_hex: str,
    max_uid_exclusive: int = 256,
) -> str:
    if netuid <= 0 or commit_tempo < 0 or not validator_hotkey.strip():
        raise ValueError("INVALID_CRV3_COMMIT_DOMAIN")
    if not is_hex64_str(reveal_salt_hex):
        raise ValueError("INVALID_CRV3_REVEAL_SALT")
    validate_u16_weight_vector(miner_uids, weights_u16, max_uid_exclusive)
    pairs = ",".join(f"{u}:{w}" for u, w in zip(miner_uids, weights_u16))
    raw = (
        f"VERISUBNET_V1_CRV3_WEIGHT_COMMIT|{netuid}|{commit_tempo}|"
        f"{validator_hotkey}|{pairs}|{reveal_salt_hex}"
    ).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def verify_crv3_pre_reveal_commit_envelope(commit_record: Mapping[str, Any]) -> None:
    if not isinstance(commit_record, Mapping):
        raise ValueError("INVALID_CRV3_COMMIT_ENVELOPE")
    for raw_k in commit_record.keys():
        low_k = str(raw_k).lower()
        for banned in FORBIDDEN_CRV3_PRE_REVEAL_KEYS:
            if low_k == banned or banned in low_k:
                raise ValueError(f"CRV3_PRE_REVEAL_PLAINTEXT_WEIGHT_LEAK:{raw_k}")
    if not is_hex64_str(commit_record.get("weight_commit_hash")):
        raise ValueError("MISSING_CRV3_COMMIT_HASH")


def verify_crv3_weight_reveal(
    netuid: int,
    commit_tempo: int,
    current_tempo: int,
    validator_hotkey: str,
    committed_hash_hex: str,
    miner_uids: Sequence[int],
    weights_u16: Sequence[int],
    reveal_salt_hex: str,
    max_uid_exclusive: int = 256,
) -> None:
    if current_tempo < commit_tempo + CRV3_REVEAL_DELAY_TEMPOS:
        raise ValueError(
            f"CRV3_SAME_TEMPO_PREMATURE_REVEAL_BLOCKED:{current_tempo}<{commit_tempo + CRV3_REVEAL_DELAY_TEMPOS}"
        )
    if current_tempo > commit_tempo + CRV3_MAX_REVEAL_WINDOW_TEMPOS:
        raise ValueError(
            f"CRV3_EXPIRED_STALE_TEMPO_REVEAL_BLOCKED:{current_tempo}>{commit_tempo + CRV3_MAX_REVEAL_WINDOW_TEMPOS}"
        )
    recomputed = compute_crv3_weight_commitment(
        netuid,
        commit_tempo,
        validator_hotkey,
        miner_uids,
        weights_u16,
        reveal_salt_hex,
        max_uid_exclusive,
    )
    if not hmac.compare_digest(recomputed, str(committed_hash_hex)):
        raise ValueError("CRV3_COMMIT_REVEAL_HASH_MISMATCH")


def verify_uid_deregistration_immunity(
    registered_block: int, current_block: int, immunity_period_blocks: int = DEFAULT_IMMUNITY_PERIOD_BLOCKS
) -> None:
    if current_block < registered_block + immunity_period_blocks:
        raise ValueError(
            f"IMMUNITY_PERIOD_DEREGISTRATION_BLOCKED:{current_block}<{registered_block + immunity_period_blocks}"
        )


def verify_tempo_rao_emission_conservation(
    owner_cut_rao: int,
    validator_dividends_rao: Sequence[int],
    miner_incentives_rao: Sequence[int],
    expected_tempo_emission_rao: int,
) -> int:
    if isinstance(owner_cut_rao, bool) or not isinstance(owner_cut_rao, int) or owner_cut_rao < 0:
        raise ValueError("INVALID_OWNER_CUT_RAO")
    if (
        isinstance(expected_tempo_emission_rao, bool)
        or not isinstance(expected_tempo_emission_rao, int)
        or expected_tempo_emission_rao <= 0
    ):
        raise ValueError("INVALID_EXPECTED_TEMPO_EMISSION_RAO")

    div_sum = 0
    for d in validator_dividends_rao:
        if isinstance(d, bool) or not isinstance(d, int) or d < 0:
            raise ValueError("INVALID_VALIDATOR_DIVIDEND_RAO")
        div_sum += d

    inc_sum = 0
    for m in miner_incentives_rao:
        if isinstance(m, bool) or not isinstance(m, int) or m < 0:
            raise ValueError("INVALID_MINER_INCENTIVE_RAO")
        inc_sum += m

    accounted = owner_cut_rao + div_sum + inc_sum
    if accounted != expected_tempo_emission_rao:
        raise ValueError(
            f"RAO_EMISSION_CONSERVATION_DRIFT:accounted={accounted}!=expected={expected_tempo_emission_rao}"
        )
    return 0
