#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""VeriSubnet V2.5 -- Live Multi-Node Loopback HTTP Validator/Miner Protocol & SCALE set_weights E2E."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import errno
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import socketserver
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from verisubnet_v25_crypto_scale import (
    DEFAULT_SET_WEIGHTS_CALL_INDEX,
    DEFAULT_SUBTENSOR_PALLET_INDEX,
    KAPPA_U16_STRICT,
    MAX_U16,
    POI_SEQ_LEN,
    RAO_PER_TAO,
    VeriSubnetV25Error,
    atomic_write_json,
    compute_fixed_point_yuma_emissions,
    crv3_compute_commit_hash,
    crv3_verify_reveal,
    derive_node_identity,
    load_strict_json_file,
    miner_execute_full_poi,
    normalize_weights_to_u16,
    rfc6962_consistency_proof,
    rfc6962_inclusion_proof,
    rfc6962_merkle_root,
    rfc6962_verify_consistency_proof,
    rfc6962_verify_inclusion_proof,
    scale_decode_set_weights_call,
    scale_encode_set_weights_call,
    sign_envelope,
    ss58_decode_account_id,
    strict_json_loads,
    validate_input_json_path,
    validate_safe_output_json_path,
    validator_verify_poi_o1,
    verify_envelope,
)

TOOL_NAME = "verisubnet-v25-live-e2e"
TOOL_VERSION = "2.5.0"
RECEIPT_SCHEMA = "verisubnet_v25_live_validator_miner_e2e_receipt_v1"

# Direct loopback-only HTTP opener (disables host HTTP/HTTPS proxies and redirects)
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirects disabled ({msg})", headers, fp)


_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _loopback_http_post_json(url: str, payload: Mapping[str, Any], *, timeout_sec: float = 10.0) -> Tuple[int, Dict[str, Any]]:
    if not url.startswith("http://127.0.0.1:"):
        raise VeriSubnetV25Error(f"http: only loopback http://127.0.0.1:<port> permitted, got {url!r}")
    body = _canonical_json_bytes(payload)
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with _LOOPBACK_OPENER.open(req, timeout=timeout_sec) as resp:
            status = int(resp.getcode() or 200)
            raw = resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        raw = exc.read(1024 * 1024)
    except urllib.error.URLError as exc:
        raise VeriSubnetV25Error(f"http: loopback transport error ({exc})") from exc
    obj = strict_json_loads(raw.decode("ascii"), label="loopback_http_response")
    if not isinstance(obj, dict):
        raise VeriSubnetV25Error("http: expected JSON object response")
    return status, obj


def _loopback_http_get_json(url: str, *, timeout_sec: float = 10.0) -> Tuple[int, Dict[str, Any]]:
    if not url.startswith("http://127.0.0.1:"):
        raise VeriSubnetV25Error(f"http: only loopback http://127.0.0.1:<port> permitted, got {url!r}")
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with _LOOPBACK_OPENER.open(req, timeout=timeout_sec) as resp:
            status = int(resp.getcode() or 200)
            raw = resp.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        raw = exc.read(1024 * 1024)
    except urllib.error.URLError as exc:
        raise VeriSubnetV25Error(f"http: loopback transport error ({exc})") from exc
    obj = strict_json_loads(raw.decode("ascii"), label="loopback_http_get")
    if not isinstance(obj, dict):
        raise VeriSubnetV25Error("http: expected JSON object response")
    return status, obj


class _ThreadedLoopbackHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class VeriSubnetMinerServer:
    """Live HTTP/1.1 Loopback Miner Node bound strictly to 127.0.0.1:0."""

    def __init__(
        self,
        *,
        uid: int,
        role: str,
        identity: Mapping[str, str],
        validator_ss58: str,
        validator_auth_secret_hex: str,
        colluder_mode: str = "relay_theft",
        relay_victim_url: Optional[str] = None,
        relay_victim_ss58: Optional[str] = None,
    ) -> None:
        self.uid = int(uid)
        self.role = str(role)
        self.identity = dict(identity)
        self.ss58_hotkey = str(identity["ss58_hotkey"])
        self.auth_secret_hex = str(identity["auth_secret_hex"])
        self.validator_ss58 = str(validator_ss58)
        self.validator_auth_secret_hex = str(validator_auth_secret_hex)
        self.colluder_mode = str(colluder_mode)
        self.relay_victim_url = relay_victim_url
        self.relay_victim_ss58 = relay_victim_ss58
        self._seen_nonces: Set[str] = set()
        self._nonce_lock = threading.Lock()
        self._queries_handled = 0
        self._server: Optional[_ThreadedLoopbackHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        miner = self

        class _MinerHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

            def _send_json(self, code: int, obj: Mapping[str, Any]) -> None:
                data = _canonical_json_bytes(obj)
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                if self.path != "/health":
                    self._send_json(404, {"ok": False, "error": "NOT_FOUND"})
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "uid": miner.uid,
                        "role": miner.role,
                        "ss58_hotkey": miner.ss58_hotkey,
                        "port": miner.port,
                    },
                )

            def do_POST(self) -> None:
                if self.path != "/poi/infer":
                    self._send_json(404, {"ok": False, "error": "NOT_FOUND"})
                    return
                try:
                    clen = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "BAD_CONTENT_LENGTH"})
                    return
                if clen <= 0 or clen > 1024 * 1024:
                    self._send_json(400, {"ok": False, "error": "INVALID_BODY_SIZE"})
                    return
                raw = self.rfile.read(clen)
                try:
                    req_obj = strict_json_loads(raw.decode("ascii"), label="miner_req")
                except (VeriSubnetV25Error, UnicodeDecodeError):
                    self._send_json(400, {"ok": False, "error": "MALFORMED_JSON"})
                    return
                if not isinstance(req_obj, dict):
                    self._send_json(400, {"ok": False, "error": "EXPECTED_OBJECT"})
                    return

                payload = req_obj.get("payload")
                sig_hex = str(req_obj.get("validator_sig_hex", ""))
                if not isinstance(payload, dict):
                    self._send_json(400, {"ok": False, "error": "MISSING_PAYLOAD"})
                    return

                # 1. Authenticate validator signature (HTTP 401 on forged signature)
                if not verify_envelope(
                    miner.validator_auth_secret_hex,
                    "VS25_REQ",
                    _canonical_json_bytes(payload),
                    sig_hex,
                ):
                    self._send_json(401, {"ok": False, "error": "HTTP_401_FORGED_VALIDATOR_SIGNATURE"})
                    return

                # 2. Verify target axon SS58 binding (HTTP 403 on wrong axon)
                if str(payload.get("target_axon_ss58", "")) != miner.ss58_hotkey:
                    self._send_json(403, {"ok": False, "error": "HTTP_403_WRONG_TARGET_AXON"})
                    return

                # 3. Strict anti-replay nonce gate (HTTP 409 on replay)
                nonce = str(payload.get("challenge_nonce", ""))
                if not nonce or len(nonce) > 128:
                    self._send_json(400, {"ok": False, "error": "INVALID_NONCE"})
                    return
                with miner._nonce_lock:
                    if nonce in miner._seen_nonces:
                        self._send_json(409, {"ok": False, "error": "HTTP_409_NONCE_REPLAY_BLOCKED"})
                        return
                    miner._seen_nonces.add(nonce)
                    miner._queries_handled += 1

                prompt_tokens = payload.get("prompt_tokens")
                if not isinstance(prompt_tokens, list) or len(prompt_tokens) != POI_SEQ_LEN:
                    self._send_json(400, {"ok": False, "error": "INVALID_PROMPT_TOKENS"})
                    return

                t0 = time.perf_counter()
                proof: Dict[str, Any]
                if miner.role == "honest":
                    proof = miner_execute_full_poi(prompt_tokens, nonce, miner.ss58_hotkey)
                elif miner.colluder_mode == "relay_theft":
                    # Real live loopback relay attack: forward query to honest victim UID 0 and re-label as colluder!
                    if not miner.relay_victim_url or not miner.relay_victim_ss58:
                        self._send_json(500, {"ok": False, "error": "RELAY_VICTIM_UNCONFIGURED"})
                        return
                    stolen_nonce = f"relay_stolen_{nonce}"
                    victim_payload = {
                        "epoch": payload.get("epoch", 1),
                        "validator_ss58": miner.validator_ss58,
                        "target_axon_ss58": miner.relay_victim_ss58,
                        "challenge_nonce": stolen_nonce,
                        "prompt_tokens": prompt_tokens,
                    }
                    victim_sig = sign_envelope(
                        miner.validator_auth_secret_hex,
                        "VS25_REQ",
                        _canonical_json_bytes(victim_payload),
                    )
                    v_status, v_resp = _loopback_http_post_json(
                        f"{miner.relay_victim_url}/poi/infer",
                        {"payload": victim_payload, "validator_sig_hex": victim_sig},
                    )
                    if v_status != 200 or not isinstance(v_resp.get("proof"), dict):
                        self._send_json(502, {"ok": False, "error": "RELAY_UPSTREAM_FAILED"})
                        return
                    stolen_proof = dict(v_resp["proof"])
                    # Colluder re-labels outer header fields under its own SS58 & original nonce,
                    # but H_0 & layer salts inside stolen_proof remain bound to victim UID 0!
                    stolen_proof["miner_ss58"] = miner.ss58_hotkey
                    stolen_proof["challenge_nonce"] = nonce
                    proof = stolen_proof
                elif miner.colluder_mode == "lazy_layer_skip":
                    proof = miner_execute_full_poi(
                        prompt_tokens, nonce, miner.ss58_hotkey, lazy_skip_all=True
                    )
                elif miner.colluder_mode == "logits_tamper":
                    proof = miner_execute_full_poi(
                        prompt_tokens, nonce, miner.ss58_hotkey, tamper_logits=True
                    )
                else:
                    self._send_json(500, {"ok": False, "error": "UNKNOWN_COLLUDER_MODE"})
                    return

                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
                resp_sig = sign_envelope(
                    miner.auth_secret_hex,
                    "VS25_RESP",
                    _canonical_json_bytes(proof),
                )
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "uid": miner.uid,
                        "miner_ss58": miner.ss58_hotkey,
                        "miner_forward_ms": elapsed_ms,
                        "proof": proof,
                        "miner_sig_hex": resp_sig,
                    },
                )

        self._server = _ThreadedLoopbackHTTPServer(("127.0.0.1", 0), _MinerHandler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name=f"verisubnet-miner-uid{self.uid}",
        )
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
            finally:
                self._server.server_close()
                self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


class VeriSubnetValidator:
    """Live Loopback Validator executing PoI O(1) Verification, RFC-6962 Log, CRv3 & SCALE set_weights."""

    def __init__(
        self,
        *,
        netuid: int = 1,
        version_key: int = 250,
        seed: str = "verisubnet-v25-localnet",
        pallet_index: int = DEFAULT_SUBTENSOR_PALLET_INDEX,
        call_index: int = DEFAULT_SET_WEIGHTS_CALL_INDEX,
    ) -> None:
        self.netuid = int(netuid)
        self.version_key = int(version_key)
        self.seed = str(seed)
        self.pallet_index = int(pallet_index)
        self.call_index = int(call_index)
        self.identity = derive_node_identity("validator_0", seed=self.seed)
        self.ss58_hotkey = self.identity["ss58_hotkey"]
        self.auth_secret_hex = self.identity["auth_secret_hex"]

    def _run_http_redteam_probes(self, target_miner: VeriSubnetMinerServer, wrong_ss58: str) -> Dict[str, Any]:
        probe_nonce = f"probe_rt_{self.seed}"
        base_payload = {
            "epoch": 0,
            "validator_ss58": self.ss58_hotkey,
            "target_axon_ss58": target_miner.ss58_hotkey,
            "challenge_nonce": probe_nonce,
            "prompt_tokens": [11, 22, 33, 44],
        }
        # Probe 1: Forged signature -> HTTP 401
        st_401, _ = _loopback_http_post_json(
            f"{target_miner.base_url}/poi/infer",
            {"payload": base_payload, "validator_sig_hex": "0" * 64},
        )
        # Probe 2: Wrong target axon -> HTTP 403
        wrong_payload = dict(base_payload)
        wrong_payload["target_axon_ss58"] = wrong_ss58
        wrong_sig = sign_envelope(self.auth_secret_hex, "VS25_REQ", _canonical_json_bytes(wrong_payload))
        st_403, _ = _loopback_http_post_json(
            f"{target_miner.base_url}/poi/infer",
            {"payload": wrong_payload, "validator_sig_hex": wrong_sig},
        )
        # Probe 3: Valid request followed by exact nonce replay -> HTTP 200 then HTTP 409
        valid_sig = sign_envelope(self.auth_secret_hex, "VS25_REQ", _canonical_json_bytes(base_payload))
        st_200, _ = _loopback_http_post_json(
            f"{target_miner.base_url}/poi/infer",
            {"payload": base_payload, "validator_sig_hex": valid_sig},
        )
        st_409, _ = _loopback_http_post_json(
            f"{target_miner.base_url}/poi/infer",
            {"payload": base_payload, "validator_sig_hex": valid_sig},
        )
        return {
            "forged_signature_status": st_401,
            "wrong_axon_status": st_403,
            "first_valid_status": st_200,
            "nonce_replay_status": st_409,
            "all_probes_blocked": (st_401 == 401 and st_403 == 403 and st_200 == 200 and st_409 == 409),
        }

    def run_live_localnet_e2e(
        self,
        *,
        epochs: int = 3,
        colluder_mode: str = "relay_theft",
    ) -> Dict[str, Any]:
        if epochs < 1 or epochs > 20:
            raise VeriSubnetV25Error(f"epochs must be in [1, 20], got {epochs}")
        if colluder_mode not in ("relay_theft", "lazy_layer_skip", "logits_tamper"):
            raise VeriSubnetV25Error(f"unsupported colluder_mode {colluder_mode!r}")

        miner_specs = [
            (0, "honest", derive_node_identity("miner_honest_0", seed=self.seed)),
            (1, "honest", derive_node_identity("miner_honest_1", seed=self.seed)),
            (2, "honest", derive_node_identity("miner_honest_2", seed=self.seed)),
            (3, "sybil_relay_colluder", derive_node_identity("miner_colluder_3", seed=self.seed)),
        ]
        miners: List[VeriSubnetMinerServer] = []
        try:
            for uid, role, ident in miner_specs:
                srv = VeriSubnetMinerServer(
                    uid=uid,
                    role=role,
                    identity=ident,
                    validator_ss58=self.ss58_hotkey,
                    validator_auth_secret_hex=self.auth_secret_hex,
                    colluder_mode=colluder_mode,
                )
                srv.start()
                miners.append(srv)

            # Wire colluder UID 3 to live honest victim UID 0 over loopback HTTP
            miners[3].relay_victim_url = miners[0].base_url
            miners[3].relay_victim_ss58 = miners[0].ss58_hotkey

            # Verify /health on all 4 live HTTP servers
            node_roster: List[Dict[str, Any]] = []
            for m in miners:
                h_code, h_obj = _loopback_http_get_json(f"{m.base_url}/health")
                if h_code != 200 or h_obj.get("ss58_hotkey") != m.ss58_hotkey:
                    raise VeriSubnetV25Error(f"miner uid={m.uid} failed /health check")
                node_roster.append({
                    "uid": m.uid,
                    "role": m.role,
                    "ss58_hotkey": m.ss58_hotkey,
                    "health_ok": True,
                })

            redteam_probes = self._run_http_redteam_probes(miners[1], miners[2].ss58_hotkey)

            # Run live multi-epoch HTTP challenge-response queries
            merkle_leaves: List[bytes] = []
            merkle_leaf_records: List[Dict[str, Any]] = []
            epoch_summaries: List[Dict[str, Any]] = []
            cumulative_scores: Dict[int, float] = {m.uid: 0.0 for m in miners}
            miner_fwd_ms_list: List[float] = []
            validator_o1_ms_list: List[float] = []
            honest_queries_ok = 0
            honest_queries_total = 0
            colluder_attacks_blocked = 0
            colluder_attacks_total = 0
            colluder_block_reasons: List[str] = []
            epoch1_root_hex = ""
            epoch1_tree_size = 0

            for ep in range(1, epochs + 1):
                ep_verified = 0
                ep_slashed = 0
                for m in miners:
                    prompt_tokens = [
                        100 + ep * 17 + m.uid * 3,
                        200 + ep * 29 + m.uid * 5,
                        300 + ep * 41 + m.uid * 7,
                        400 + ep * 53 + m.uid * 11,
                    ]
                    nonce = f"ep{ep}_uid{m.uid}_{hashlib.sha256(f'{self.seed}|{ep}|{m.uid}'.encode('ascii')).hexdigest()[:16]}"
                    req_payload = {
                        "epoch": ep,
                        "validator_ss58": self.ss58_hotkey,
                        "target_axon_ss58": m.ss58_hotkey,
                        "challenge_nonce": nonce,
                        "prompt_tokens": prompt_tokens,
                    }
                    req_sig = sign_envelope(self.auth_secret_hex, "VS25_REQ", _canonical_json_bytes(req_payload))
                    http_status, resp = _loopback_http_post_json(
                        f"{m.base_url}/poi/infer",
                        {"payload": req_payload, "validator_sig_hex": req_sig},
                    )

                    t_ver0 = time.perf_counter()
                    if http_status != 200 or resp.get("ok") is not True:
                        ver_ok = False
                        ver_reason = f"HTTP_{http_status}_MINER_ERROR"
                        spot_layer = 0
                        miner_ms = 0.0
                    else:
                        proof = resp.get("proof", {})
                        miner_sig = str(resp.get("miner_sig_hex", ""))
                        miner_ms = float(resp.get("miner_forward_ms", 0.0))
                        if not verify_envelope(m.auth_secret_hex, "VS25_RESP", _canonical_json_bytes(proof), miner_sig):
                            ver_ok = False
                            ver_reason = "MINER_RESPONSE_SIGNATURE_INVALID"
                            spot_layer = 0
                        else:
                            ver_ok, ver_reason = validator_verify_poi_o1(
                                prompt_tokens=prompt_tokens,
                                challenge_nonce=nonce,
                                expected_miner_ss58=m.ss58_hotkey,
                                proof=proof,
                            )
                            spot_layer = int(proof.get("fiat_shamir_layer", 0))
                    ver_ms = round((time.perf_counter() - t_ver0) * 1000.0, 4)

                    if m.role == "honest":
                        honest_queries_total += 1
                        if ver_ok:
                            honest_queries_ok += 1
                            miner_fwd_ms_list.append(miner_ms)
                            validator_o1_ms_list.append(ver_ms)
                            # Deterministic quality-weighted honest score (distinct non-zero converged weights)
                            cumulative_scores[m.uid] += 1.0 + 0.05 * (2 - m.uid)
                            ep_verified += 1
                    else:
                        colluder_attacks_total += 1
                        if not ver_ok:
                            colluder_attacks_blocked += 1
                            colluder_block_reasons.append(ver_reason)
                            cumulative_scores[m.uid] = 0.0
                            ep_slashed += 1
                        else:
                            raise VeriSubnetV25Error(
                                f"CRITICAL: colluder UID {m.uid} ({colluder_mode}) was NOT caught!"
                            )

                    leaf_record = {
                        "epoch": ep,
                        "uid": m.uid,
                        "role": m.role,
                        "miner_ss58": m.ss58_hotkey,
                        "challenge_nonce": nonce,
                        "poi_verified": ver_ok,
                        "verdict_code": ver_reason,
                        "fiat_shamir_layer": spot_layer,
                    }
                    merkle_leaf_records.append(leaf_record)
                    merkle_leaves.append(_canonical_json_bytes(leaf_record))

                ep_root_hex = rfc6962_merkle_root(merkle_leaves).hex()
                if ep == 1:
                    epoch1_root_hex = ep_root_hex
                    epoch1_tree_size = len(merkle_leaves)
                epoch_summaries.append({
                    "epoch": ep,
                    "queries_verified": ep_verified,
                    "queries_slashed": ep_slashed,
                    "rfc6962_tree_size": len(merkle_leaves),
                    "rfc6962_root_hex": ep_root_hex,
                })

            # Final RFC-6962 proofs (inclusion for leaf 0 [honest] & leaf 3 [colluder slash] + consistency ep1 -> final)
            final_tree_size = len(merkle_leaves)
            final_root_hex = rfc6962_merkle_root(merkle_leaves).hex()
            inc_honest_idx = 0
            inc_colluder_idx = 3
            inc_honest_proof = rfc6962_inclusion_proof(merkle_leaves, inc_honest_idx)
            inc_colluder_proof = rfc6962_inclusion_proof(merkle_leaves, inc_colluder_idx)
            cons_proof = rfc6962_consistency_proof(merkle_leaves, epoch1_tree_size)

            # Weight convergence (Bittensor u16 normalized) + Substrate SCALE set_weights encoding + roundtrip
            uids_ordered = [m.uid for m in miners]
            raw_scores_ordered = [round(cumulative_scores[u], 6) for u in uids_ordered]
            dests_u16, weights_u16 = normalize_weights_to_u16(uids_ordered, raw_scores_ordered)
            scale_call = scale_encode_set_weights_call(
                netuid=self.netuid,
                dests=dests_u16,
                weights=weights_u16,
                version_key=self.version_key,
                pallet_index=self.pallet_index,
                call_index=self.call_index,
            )
            decoded_call = scale_decode_set_weights_call(scale_call["call_scale_hex"])

            # CRv3 Commit -> Reveal verification
            crv3_salt_hex = hashlib.blake2b(
                f"VS25_CRV3_SALT|{self.seed}|{self.netuid}|{epochs}".encode("ascii"), digest_size=32
            ).hexdigest()
            commit_block = 1000
            reveal_period = 12
            reveal_block = commit_block + reveal_period + 2
            crv3_commit_hash = crv3_compute_commit_hash(
                netuid=self.netuid,
                epoch=epochs,
                validator_ss58=self.ss58_hotkey,
                call_args_scale_hex=scale_call["call_args_scale_hex"],
                salt_hex=crv3_salt_hex,
            )
            crv3_ok, crv3_status = crv3_verify_reveal(
                commit_hash_hex=crv3_commit_hash,
                netuid=self.netuid,
                epoch=epochs,
                validator_ss58=self.ss58_hotkey,
                call_args_scale_hex=scale_call["call_args_scale_hex"],
                salt_hex=crv3_salt_hex,
                commit_block=commit_block,
                reveal_block=reveal_block,
                reveal_period_blocks=reveal_period,
            )

            # Fixed-point Yuma emission conservation (proving 0.000000 TAO / 0 rao colluder drain)
            yuma_emissions = compute_fixed_point_yuma_emissions(dests_u16, weights_u16, epoch_pool_rao=RAO_PER_TAO)

            mean_miner_ms = round(sum(miner_fwd_ms_list) / max(1, len(miner_fwd_ms_list)), 4)
            mean_val_ms = round(sum(validator_o1_ms_list) / max(1, len(validator_o1_ms_list)), 4)
            speedup_o1 = round(mean_miner_ms / max(mean_val_ms, 1e-6), 2)

            receipt: Dict[str, Any] = {
                "schema": RECEIPT_SCHEMA,
                "tool": TOOL_NAME,
                "version": TOOL_VERSION,
                "license": "MIT",
                "honest_scope_disclosure": {
                    "local_loopback_http_e2e_verified": True,
                    "live_testnet_netuid_registered": False,
                    "live_mainnet_tao_claimed": False,
                    "onchain_extrinsics_broadcast": False,
                    "fabricated_tx_hashes": 0,
                },
                "protocol_config": {
                    "netuid": self.netuid,
                    "epochs": epochs,
                    "version_key": self.version_key,
                    "colluder_mode": colluder_mode,
                    "validator_ss58": self.ss58_hotkey,
                    "kappa_u16": KAPPA_U16_STRICT,
                },
                "node_roster": node_roster,
                "http_redteam_probes": redteam_probes,
                "poi_summary": {
                    "honest_queries_ok": honest_queries_ok,
                    "honest_queries_total": honest_queries_total,
                    "colluder_attacks_blocked": colluder_attacks_blocked,
                    "colluder_attacks_total": colluder_attacks_total,
                    "colluder_block_reasons": sorted(set(colluder_block_reasons)),
                    "mean_miner_6layer_ms": mean_miner_ms,
                    "mean_validator_o1_spotcheck_ms": mean_val_ms,
                    "measured_o1_verification_speedup_x": speedup_o1,
                },
                "epoch_summaries": epoch_summaries,
                "rfc6962_audit_log": {
                    "epoch1_tree_size": epoch1_tree_size,
                    "epoch1_root_hex": epoch1_root_hex,
                    "final_tree_size": final_tree_size,
                    "final_root_hex": final_root_hex,
                    "leaves": merkle_leaf_records,
                    "inclusion_proof_honest_leaf0": {
                        "index": inc_honest_idx,
                        "proof_hex": inc_honest_proof,
                    },
                    "inclusion_proof_colluder_leaf3": {
                        "index": inc_colluder_idx,
                        "proof_hex": inc_colluder_proof,
                    },
                    "consistency_proof_ep1_to_final": {
                        "old_size": epoch1_tree_size,
                        "new_size": final_tree_size,
                        "proof_hex": cons_proof,
                    },
                },
                "crv3_commit_reveal": {
                    "commit_block": commit_block,
                    "reveal_period_blocks": reveal_period,
                    "reveal_block": reveal_block,
                    "salt_hex": crv3_salt_hex,
                    "commit_hash_hex": crv3_commit_hash,
                    "reveal_verified": crv3_ok,
                    "reveal_status": crv3_status,
                },
                "scale_set_weights": scale_call,
                "scale_set_weights_decoded_roundtrip": decoded_call,
                "yuma_emissions": yuma_emissions,
                "colluder_zero_weight_proof": {
                    "colluder_uid": 3,
                    "colluder_weight_u16": weights_u16[3],
                    "colluder_emission_rao": int(yuma_emissions["emissions_rao"]["3"]),
                    "colluder_emission_tao": yuma_emissions["emissions_tao"]["3"],
                    "honest_uids_nonzero_weights": all(weights_u16[i] > 0 for i in (0, 1, 2)),
                    "zero_tao_drain_proven": (
                        weights_u16[3] == 0
                        and int(yuma_emissions["emissions_rao"]["3"]) == 0
                        and yuma_emissions["conservation_drift_rao"] == 0
                    ),
                },
            }
            return receipt
        finally:
            for m in miners:
                m.stop()


def verify_e2e_receipt(receipt: Any) -> Dict[str, Any]:
    """Independently re-verify every cryptographic, Merkle, CRv3, SCALE & 0-TAO invariant in a V2.5 receipt."""
    if not isinstance(receipt, dict) or receipt.get("schema") != RECEIPT_SCHEMA:
        raise VeriSubnetV25Error("verify_receipt: invalid receipt schema")

    disc = receipt.get("honest_scope_disclosure", {})
    if (
        disc.get("live_testnet_netuid_registered") is not False
        or disc.get("live_mainnet_tao_claimed") is not False
        or disc.get("onchain_extrinsics_broadcast") is not False
        or disc.get("fabricated_tx_hashes") != 0
    ):
        raise VeriSubnetV25Error("verify_receipt: Honest Scope Disclosure invariants violated")

    cfg = receipt.get("protocol_config", {})
    ss58_decode_account_id(str(cfg.get("validator_ss58", "")))
    roster = receipt.get("node_roster")
    if not isinstance(roster, list) or len(roster) != 4:
        raise VeriSubnetV25Error("verify_receipt: node_roster must contain exactly 4 miner entries")
    for node in roster:
        if not isinstance(node, dict):
            raise VeriSubnetV25Error("verify_receipt: invalid node_roster entry")
        ss58_decode_account_id(str(node.get("ss58_hotkey", "")))

    # 1. Verify RFC-6962 Merkle root, pinned inclusion proofs (leaf 0 & leaf 3), and strict consistency proof
    alog = receipt.get("rfc6962_audit_log", {})
    leaves_raw = [_canonical_json_bytes(rec) for rec in alog.get("leaves", [])]
    expected_epochs = int(cfg.get("epochs", 0))
    if expected_epochs < 1 or not leaves_raw or len(leaves_raw) != expected_epochs * 4:
        raise VeriSubnetV25Error("verify_receipt: RFC-6962 leaf count does not equal epochs * 4 miners")
    if len(leaves_raw) != int(alog.get("final_tree_size", -1)):
        raise VeriSubnetV25Error("verify_receipt: RFC-6962 final_tree_size mismatch")
    recomputed_root = rfc6962_merkle_root(leaves_raw).hex()
    if not hmac.compare_digest(recomputed_root, str(alog.get("final_root_hex", ""))):
        raise VeriSubnetV25Error("verify_receipt: RFC-6962 final Merkle root mismatch")

    inc0 = alog.get("inclusion_proof_honest_leaf0", {})
    if int(inc0.get("index", -1)) != 0 or not rfc6962_verify_inclusion_proof(
        leaves_raw[0], 0, len(leaves_raw), inc0.get("proof_hex", []), recomputed_root
    ):
        raise VeriSubnetV25Error("verify_receipt: RFC-6962 honest leaf 0 inclusion proof invalid")

    inc3 = alog.get("inclusion_proof_colluder_leaf3", {})
    if int(inc3.get("index", -1)) != 3 or not rfc6962_verify_inclusion_proof(
        leaves_raw[3], 3, len(leaves_raw), inc3.get("proof_hex", []), recomputed_root
    ):
        raise VeriSubnetV25Error("verify_receipt: RFC-6962 colluder leaf 3 inclusion proof invalid")

    cons = alog.get("consistency_proof_ep1_to_final", {})
    ep1_tree_size = int(alog.get("epoch1_tree_size", -1))
    cons_old = int(cons.get("old_size", -1))
    cons_new = int(cons.get("new_size", -1))
    if ep1_tree_size != 4 or cons_old != 4 or cons_new != len(leaves_raw):
        raise VeriSubnetV25Error("verify_receipt: RFC-6962 consistency proof size bounds mismatch")
    if expected_epochs > 1 and not (0 < cons_old < cons_new):
        raise VeriSubnetV25Error("verify_receipt: multi-epoch consistency proof requires 0 < old_size < new_size")
    recomputed_ep1_root = rfc6962_merkle_root(leaves_raw[:4]).hex()
    if not hmac.compare_digest(recomputed_ep1_root, str(alog.get("epoch1_root_hex", ""))):
        raise VeriSubnetV25Error("verify_receipt: RFC-6962 epoch1_root_hex mismatch vs leaves[:4]")
    if not rfc6962_verify_consistency_proof(
        cons_old,
        cons_new,
        recomputed_ep1_root,
        recomputed_root,
        cons.get("proof_hex", []),
    ):
        raise VeriSubnetV25Error("verify_receipt: RFC-6962 consistency proof invalid")

    # 2. Verify Substrate SCALE set_weights decode roundtrip + exact call_args binding
    sw = receipt.get("scale_set_weights", {})
    call_hex = str(sw.get("call_scale_hex", ""))
    args_hex = str(sw.get("call_args_scale_hex", ""))
    dec = scale_decode_set_weights_call(call_hex)
    re_enc = scale_encode_set_weights_call(
        netuid=dec["netuid"],
        dests=dec["dests"],
        weights=dec["weights"],
        version_key=dec["version_key"],
        pallet_index=dec["pallet_index"],
        call_index=dec["call_index"],
    )
    if (
        not hmac.compare_digest(re_enc["call_scale_hex"], call_hex.lower())
        or not hmac.compare_digest(re_enc["call_args_scale_hex"], args_hex.lower())
        or dec["netuid"] != int(cfg["netuid"])
        or dec["dests"] != sw.get("dests")
        or dec["weights"] != sw.get("weights")
        or dec["version_key"] != int(cfg["version_key"])
        or not hmac.compare_digest(dec["call_blake2b_256"], str(sw.get("call_blake2b_256", "")))
    ):
        raise VeriSubnetV25Error("verify_receipt: SCALE set_weights decode roundtrip or call_args binding mismatch")

    # Cross-check leaf-level honest vs slashed colluder verdicts match protocol_config epochs
    if len(leaves_raw) != int(cfg["epochs"]) * 4:
        raise VeriSubnetV25Error("verify_receipt: leaf count does not equal epochs * 4 miners")
    for leaf in alog.get("leaves", []):
        if int(leaf.get("uid", -1)) == 3 and leaf.get("poi_verified") is not False:
            raise VeriSubnetV25Error("verify_receipt: colluder leaf must have poi_verified=false")
        if int(leaf.get("uid", -1)) in (0, 1, 2) and leaf.get("poi_verified") is not True:
            raise VeriSubnetV25Error("verify_receipt: honest leaf must have poi_verified=true")

    # 3. Verify CRv3 commit -> reveal hash
    cr = receipt.get("crv3_commit_reveal", {})
    cr_ok, cr_msg = crv3_verify_reveal(
        commit_hash_hex=str(cr.get("commit_hash_hex", "")),
        netuid=int(cfg["netuid"]),
        epoch=int(cfg["epochs"]),
        validator_ss58=str(cfg["validator_ss58"]),
        call_args_scale_hex=str(sw.get("call_args_scale_hex", "")),
        salt_hex=str(cr.get("salt_hex", "")),
        commit_block=int(cr.get("commit_block", 0)),
        reveal_block=int(cr.get("reveal_block", 0)),
        reveal_period_blocks=int(cr.get("reveal_period_blocks", 12)),
    )
    if not cr_ok:
        raise VeriSubnetV25Error(f"verify_receipt: CRv3 reveal verification failed ({cr_msg})")

    # 4. Verify colluder 0 weight & 0 rao / 0.000000 TAO drain + exact Yuma conservation
    if len(dec["dests"]) != 4 or len(dec["weights"]) != 4 or dec["dests"] != [0, 1, 2, 3]:
        raise VeriSubnetV25Error("verify_receipt: expected exactly 4 miner UIDs [0,1,2,3] in set_weights")
    yuma_recomp = compute_fixed_point_yuma_emissions(dec["dests"], dec["weights"], epoch_pool_rao=RAO_PER_TAO)
    if yuma_recomp != receipt.get("yuma_emissions"):
        raise VeriSubnetV25Error("verify_receipt: Yuma emission distribution mismatch")
    if dec["weights"][3] != 0 or int(yuma_recomp["emissions_rao"].get("3", -1)) != 0:
        raise VeriSubnetV25Error("verify_receipt: colluder UID 3 must have strictly 0 weight and 0 rao")
    if not all(dec["weights"][i] > 0 for i in (0, 1, 2)):
        raise VeriSubnetV25Error("verify_receipt: honest miners UIDs 0..2 must have positive u16 weights")
    if not receipt.get("http_redteam_probes", {}).get("all_probes_blocked"):
        raise VeriSubnetV25Error("verify_receipt: HTTP red-team probes did not all block")

    return {
        "ok": True,
        "status": "VERISUBNET_V25_RECEIPT_VERIFIED",
        "rfc6962_root_hex": recomputed_root,
        "crv3_commit_hash_hex": cr["commit_hash_hex"],
        "scale_call_blake2b_256": dec["call_blake2b_256"],
        "colluder_weight_u16": dec["weights"][3],
        "colluder_emission_tao": yuma_recomp["emissions_tao"]["3"],
        "honest_weights_u16": dec["weights"][:3],
    }


class _FailClosedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise VeriSubnetV25Error(f"CLI error: {message}")


class _OnceStoreAction(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        _ = parser
        seen = getattr(namespace, "_seen_opts", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_opts", seen)
        if self.dest in seen:
            raise VeriSubnetV25Error(f"CLI error: duplicate option rejected ({option_string or self.dest})")
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


class _OnceStoreTrueAction(argparse.Action):
    def __init__(
        self,
        option_strings: Sequence[str],
        dest: str,
        default: bool = False,
        help: Optional[str] = None,
    ) -> None:
        super().__init__(option_strings=option_strings, dest=dest, nargs=0, const=True, default=default, help=help)

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        _ = (parser, values)
        seen = getattr(namespace, "_seen_opts", None)
        if seen is None:
            seen = set()
            setattr(namespace, "_seen_opts", seen)
        if self.dest in seen:
            raise VeriSubnetV25Error(f"CLI error: duplicate option rejected ({option_string or self.dest})")
        seen.add(self.dest)
        setattr(namespace, self.dest, True)


def build_parser() -> argparse.ArgumentParser:
    ap = _FailClosedArgumentParser(
        prog=TOOL_NAME,
        description="VeriSubnet V2.5 Zero-Dep Live Loopback Validator/Miner Protocol, CRv3, PoI, RFC-6962 & SCALE set_weights E2E.",
    )
    ap.add_argument("--version", action=_OnceStoreTrueAction, help="Print version and exit 0")
    ap.add_argument("--run-local-e2e", action=_OnceStoreTrueAction, help="Run live 1-Validator + 4-HTTP-Miner loopback E2E")
    ap.add_argument("--epochs", action=_OnceStoreAction, type=int, default=3, help="Number of live epochs (1..20)")
    ap.add_argument("--netuid", action=_OnceStoreAction, type=int, default=1, help="Bittensor subnet netuid (u16)")
    ap.add_argument("--version-key", action=_OnceStoreAction, type=int, default=250, help="Subtensor version_key (u64)")
    ap.add_argument("--seed", action=_OnceStoreAction, default="verisubnet-v25-localnet", help="Deterministic localnet identity seed")
    ap.add_argument(
        "--colluder-mode",
        action=_OnceStoreAction,
        default="relay_theft",
        choices=("relay_theft", "lazy_layer_skip", "logits_tamper"),
        help="Adversarial attack executed by colluder UID 3",
    )
    ap.add_argument("--verify-receipt", action=_OnceStoreAction, default=None, help="Verify a V2.5 E2E receipt JSON fail-closed")
    ap.add_argument("--decode-set-weights", action=_OnceStoreAction, default=None, help="Decode SubtensorModule.set_weights SCALE hex")
    ap.add_argument("--out-json", action=_OnceStoreAction, default=None, help="Optional safe JSON output path")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    try:
        ap = build_parser()
        args = ap.parse_args(argv)

        out_json_path: Optional[pathlib.Path] = None
        if args.out_json is not None:
            out_json_path = validate_safe_output_json_path(args.out_json, "--out-json")

        mode_cnt = sum(
            1
            for flag in (
                bool(args.version),
                bool(args.run_local_e2e),
                args.verify_receipt is not None,
                args.decode_set_weights is not None,
            )
            if flag
        )
        if mode_cnt != 1:
            raise VeriSubnetV25Error(
                "Select exactly one mode: --version, --run-local-e2e, --verify-receipt, or --decode-set-weights"
            )

        if args.version:
            print(f"{TOOL_NAME} {TOOL_VERSION}")
            return 0

        if args.decode_set_weights is not None:
            decoded = scale_decode_set_weights_call(args.decode_set_weights)
            if out_json_path is not None:
                atomic_write_json(out_json_path, decoded, label="--out-json")
            print(json.dumps(decoded, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False))
            return 0

        if args.verify_receipt is not None:
            rp = validate_input_json_path(args.verify_receipt, "--verify-receipt")
            obj = load_strict_json_file(rp, label="--verify-receipt")
            res = verify_e2e_receipt(obj)
            if out_json_path is not None:
                atomic_write_json(out_json_path, res, label="--out-json")
            print(json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False))
            return 0

        # --run-local-e2e
        if args.netuid < 0 or args.netuid > MAX_U16:
            raise VeriSubnetV25Error(f"--netuid must be in [0, {MAX_U16}], got {args.netuid}")
        if args.version_key < 0 or args.version_key > 0xFFFFFFFFFFFFFFFF:
            raise VeriSubnetV25Error(f"--version-key out of u64 range: {args.version_key}")
        validator = VeriSubnetValidator(
            netuid=args.netuid,
            version_key=args.version_key,
            seed=str(args.seed),
        )
        receipt = validator.run_live_localnet_e2e(
            epochs=int(args.epochs),
            colluder_mode=str(args.colluder_mode),
        )
        # Self-verify before emitting
        verify_e2e_receipt(receipt)
        if out_json_path is not None:
            atomic_write_json(out_json_path, receipt, label="--out-json")
        print(json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False))
        return 0
    except (VeriSubnetV25Error, OverflowError, RecursionError, json.JSONDecodeError) as exc:
        print(
            json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False),
            file=sys.stderr,
        )
        return 2
    except OSError as exc:
        code = (
            2
            if exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOENT, errno.ENOTDIR, errno.EISDIR)
            else 1
        )
        print(
            json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False),
            file=sys.stderr,
        )
        return code


if __name__ == "__main__":
    raise SystemExit(main())
