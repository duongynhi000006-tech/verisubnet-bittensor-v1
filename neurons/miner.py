#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2 -- Bittensor Axon Miner Neuron (Real HTTP/1.1 TCP Server).

Implements a real network-listening Bittensor Axon server:
  - Listens on a local TCP port (`127.0.0.1:<port>`) serving:
      GET  /health               -> miner SS58 hotkey, model_id, weights_sha256, adversary_mode
      POST /VeriInferenceSynapse -> authenticated quantized 6-layer Transformer PoI execution
  - Enforces Ed25519 Dendrite signature verification, SHA-256 request body hash verification,
    axon hotkey binding, and per-validator monotonic nonce anti-replay protection.
  - Signs every VeriInferenceSynapse response with the miner's Ed25519 hotkey.
  - Supports `--adversary-mode` (`honest`, `relay`, `lazy_layer`, `tamper_logits`) strictly for
    end-to-end multi-process red-team validation against live validator TCP challenges.
  - Supports optional `--use-bt-axon` attachment when `bittensor` SDK is installed.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import signal
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from verisubnet.crypto import (
    NeuronKeypair,
    NonceReplayGuard,
    build_synapse_signing_message,
    verify_ed25519_ss58,
)
from verisubnet.neural_poi import MODEL_ID, QuantizedTransformerPoI
from verisubnet.protocol import SYNAPSE_ROUTE, VeriInferenceSynapse

MAX_REQUEST_BYTES = 131072


class VeriSubnetMinerNode:
    """Stateful Bittensor Axon miner executing quantized 6-layer Transformer PoI."""

    def __init__(
        self,
        keypair: NeuronKeypair,
        adversary_mode: str = "honest",
        relay_target_url: Optional[str] = None,
        relay_victim_hotkey: Optional[str] = None,
    ) -> None:
        if adversary_mode not in ("honest", "relay", "lazy_layer", "tamper_logits"):
            raise ValueError(f"Unsupported adversary_mode: {adversary_mode!r}")
        self.keypair = keypair
        self.adversary_mode = adversary_mode
        self.relay_target_url = relay_target_url
        self.relay_victim_hotkey = relay_victim_hotkey
        self.model = QuantizedTransformerPoI(MODEL_ID)
        self.replay_guard = NonceReplayGuard()
        self.requests_served = 0
        self.requests_rejected = 0
        self._lock = threading.Lock()
        self._relay_client_kp = (
            NeuronKeypair.from_seed_phrase(f"relay-proxy-{keypair.label}")
            if adversary_mode == "relay"
            else None
        )
        self._relay_nonce = 1000

    def _steal_from_victim_axon(self, syn: VeriInferenceSynapse) -> Optional[Dict[str, Any]]:
        """
        Real network relay attack: forwards the exact challenge tokens & nonce over TCP
        to an honest victim miner, captures the victim's valid proof, and attempts to
        re-submit it under the relay miner's own hotkey signature.
        """
        if not self.relay_target_url or not self.relay_victim_hotkey or self._relay_client_kp is None:
            return None
        with self._lock:
            self._relay_nonce += 1
            r_nonce = self._relay_nonce

        proxied = VeriInferenceSynapse(
            challenge_id=syn.challenge_id,
            model_id=syn.model_id,
            token_ids=list(syn.token_ids),
            nonce=syn.nonce,
            target_miner_hotkey=self.relay_victim_hotkey,
            dendrite_hotkey=self._relay_client_kp.ss58_hotkey,
            dendrite_nonce=r_nonce,
        )
        msg = build_synapse_signing_message(
            "DENDRITE_REQ",
            r_nonce,
            proxied.dendrite_hotkey,
            proxied.target_miner_hotkey,
            proxied.challenge_id,
            proxied.computed_body_hash,
        )
        proxied.dendrite_signature = self._relay_client_kp.sign_hex(msg)
        req_bytes = json.dumps(proxied.to_wire_dict(), separators=(",", ":")).encode("utf-8")
        url = self.relay_target_url.rstrip("/") + SYNAPSE_ROUTE
        req = urllib.request.Request(
            url,
            data=req_bytes,
            headers=proxied.to_dendrite_headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15.0) as resp:
                stolen = json.loads(resp.read().decode("utf-8"))
            return {
                "model_id": stolen.get("model_id"),
                "model_weights_sha256": stolen.get("model_weights_sha256"),
                "activation_merkle_root": stolen.get("activation_merkle_root"),
                "logits": stolen.get("logits"),
                "logits_sha256": stolen.get("logits_sha256"),
                "predicted_token": stolen.get("predicted_token"),
                "spot_layer_index": stolen.get("spot_layer_index"),
                "prev_layer_b64": stolen.get("prev_layer_b64"),
                "curr_layer_b64": stolen.get("curr_layer_b64"),
                "final_layer_b64": stolen.get("final_layer_b64"),
                "proof_h0": stolen.get("proof_h0"),
                "proof_prev": stolen.get("proof_prev"),
                "proof_curr": stolen.get("proof_curr"),
                "proof_h6": stolen.get("proof_h6"),
            }
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            return None

    def handle_synapse(
        self, headers: Dict[str, str], payload: Dict[str, Any]
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        """Authenticates Dendrite headers, runs quantized Transformer PoI, and signs response."""
        try:
            syn = VeriInferenceSynapse.from_wire_dict(payload)
        except (TypeError, ValueError) as exc:
            with self._lock:
                self.requests_rejected += 1
            return 400, {"Content-Type": "application/json"}, {"error": f"INVALID_SYNAPSE: {exc}"}

        h_lower = {k.lower(): v for k, v in headers.items()}
        hdr_dendrite_hk = h_lower.get("bt_header_dendrite_hotkey", syn.dendrite_hotkey)
        hdr_dendrite_sig = h_lower.get("bt_header_dendrite_signature", syn.dendrite_signature)
        hdr_axon_hk = h_lower.get("bt_header_axon_hotkey", syn.target_miner_hotkey)
        hdr_body_hash = h_lower.get("bt_header_input_obj_body_hash", "")
        try:
            hdr_nonce = int(h_lower.get("bt_header_dendrite_nonce", syn.dendrite_nonce))
        except ValueError:
            with self._lock:
                self.requests_rejected += 1
            return 400, {"Content-Type": "application/json"}, {"error": "INVALID_DENDRITE_NONCE"}

        if hdr_axon_hk != self.keypair.ss58_hotkey or syn.target_miner_hotkey != self.keypair.ss58_hotkey:
            with self._lock:
                self.requests_rejected += 1
            return 403, {"Content-Type": "application/json"}, {"error": "AXON_HOTKEY_MISMATCH"}

        computed_hash = syn.computed_body_hash
        if hdr_body_hash and hdr_body_hash != computed_hash:
            with self._lock:
                self.requests_rejected += 1
            return 400, {"Content-Type": "application/json"}, {"error": "BODY_HASH_MISMATCH"}

        sign_msg = build_synapse_signing_message(
            "DENDRITE_REQ",
            hdr_nonce,
            hdr_dendrite_hk,
            self.keypair.ss58_hotkey,
            syn.challenge_id,
            computed_hash,
        )
        if not verify_ed25519_ss58(hdr_dendrite_hk, sign_msg, hdr_dendrite_sig):
            with self._lock:
                self.requests_rejected += 1
            return 401, {"Content-Type": "application/json"}, {"error": "INVALID_DENDRITE_SIGNATURE"}

        with self._lock:
            nonce_ok, nonce_reason = self.replay_guard.check_and_record(hdr_dendrite_hk, hdr_nonce)
        if not nonce_ok:
            with self._lock:
                self.requests_rejected += 1
            return 409, {"Content-Type": "application/json"}, {"error": nonce_reason}

        if syn.model_id != self.model.model_id:
            with self._lock:
                self.requests_rejected += 1
            return 400, {"Content-Type": "application/json"}, {"error": "UNSUPPORTED_MODEL_ID"}

        stolen_payload = None
        if self.adversary_mode == "relay":
            stolen_payload = self._steal_from_victim_axon(syn)

        try:
            proof = self.model.execute_miner_forward(
                token_ids=syn.token_ids,
                challenge_id=syn.challenge_id,
                miner_hotkey=self.keypair.ss58_hotkey,
                nonce=syn.nonce,
                adversary_mode=self.adversary_mode,
                stolen_payload=stolen_payload,
            )
        except ValueError as exc:
            with self._lock:
                self.requests_rejected += 1
            return 400, {"Content-Type": "application/json"}, {"error": f"INFERENCE_INPUT_ERROR: {exc}"}

        syn.model_weights_sha256 = proof["model_weights_sha256"]
        syn.activation_merkle_root = proof["activation_merkle_root"]
        syn.logits = proof["logits"]
        syn.logits_sha256 = proof["logits_sha256"]
        syn.predicted_token = proof["predicted_token"]
        syn.spot_layer_index = proof["spot_layer_index"]
        syn.prev_layer_b64 = proof["prev_layer_b64"]
        syn.curr_layer_b64 = proof["curr_layer_b64"]
        syn.final_layer_b64 = proof["final_layer_b64"]
        syn.proof_h0 = proof["proof_h0"]
        syn.proof_prev = proof["proof_prev"]
        syn.proof_curr = proof["proof_curr"]
        syn.proof_h6 = proof["proof_h6"]
        syn.miner_compute_ms = proof["miner_compute_ms"]
        syn.axon_hotkey = self.keypair.ss58_hotkey
        syn.axon_status_code = 200
        syn.axon_status_message = "OK"

        resp_msg = build_synapse_signing_message(
            "AXON_RESP",
            hdr_nonce,
            hdr_dendrite_hk,
            self.keypair.ss58_hotkey,
            syn.challenge_id,
            syn.response_body_hash,
        )
        syn.axon_signature = self.keypair.sign_hex(resp_msg)

        with self._lock:
            self.requests_served += 1

        return 200, syn.to_axon_headers(), syn.to_wire_dict()


def build_axon_http_server(
    node: VeriSubnetMinerNode, host: str = "127.0.0.1", port: int = 0
) -> ThreadingHTTPServer:
    """Constructs a real TCP ThreadingHTTPServer exposing the miner Axon."""

    class AxonRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format_str: str, *args: Any) -> None:
            return

        def _write_json(self, code: int, headers: Dict[str, str], body: Dict[str, Any]) -> None:
            raw = json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._write_json(
                    200,
                    {"Content-Type": "application/json"},
                    {
                        "status": "ok",
                        "axon_hotkey": node.keypair.ss58_hotkey,
                        "label": node.keypair.label,
                        "model_id": node.model.model_id,
                        "model_weights_sha256": node.model.weights_sha256,
                        "adversary_mode": node.adversary_mode,
                        "requests_served": node.requests_served,
                        "requests_rejected": node.requests_rejected,
                    },
                )
                return
            self._write_json(404, {"Content-Type": "application/json"}, {"error": "NOT_FOUND"})

        def do_POST(self) -> None:
            if self.path != SYNAPSE_ROUTE:
                self._write_json(404, {"Content-Type": "application/json"}, {"error": "UNKNOWN_SYNAPSE"})
                return
            try:
                content_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._write_json(400, {"Content-Type": "application/json"}, {"error": "BAD_LENGTH"})
                return
            if content_len <= 0 or content_len > MAX_REQUEST_BYTES:
                self._write_json(413, {"Content-Type": "application/json"}, {"error": "PAYLOAD_SIZE_REJECTED"})
                return
            raw_body = self.rfile.read(content_len)
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._write_json(400, {"Content-Type": "application/json"}, {"error": "MALFORMED_JSON"})
                return
            if not isinstance(payload, dict):
                self._write_json(400, {"Content-Type": "application/json"}, {"error": "JSON_OBJECT_REQUIRED"})
                return

            hdrs = {k: v for k, v in self.headers.items()}
            code, resp_headers, resp_body = node.handle_synapse(hdrs, payload)
            self._write_json(code, resp_headers, resp_body)

    server = ThreadingHTTPServer((host, port), AxonRequestHandler)
    server.daemon_threads = True
    return server


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="VeriSubnet V2 Bittensor Axon Miner Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8091, help="Bind TCP port (0 for ephemeral)")
    parser.add_argument("--seed", default="miner-0", help="Deterministic Ed25519 seed label")
    parser.add_argument(
        "--adversary-mode",
        default="honest",
        choices=("honest", "relay", "lazy_layer", "tamper_logits"),
        help="Execution mode (honest for production; adversary modes for red-team tests)",
    )
    parser.add_argument("--relay-target-url", default="", help="Victim Axon URL for relay test")
    parser.add_argument("--relay-victim-hotkey", default="", help="Victim SS58 hotkey for relay test")
    parser.add_argument(
        "--ready-file",
        default="",
        help="Optional JSON file path written once TCP socket is listening",
    )
    args = parser.parse_args(argv)

    kp = NeuronKeypair.from_seed_phrase(args.seed)
    node = VeriSubnetMinerNode(
        keypair=kp,
        adversary_mode=args.adversary_mode,
        relay_target_url=args.relay_target_url or None,
        relay_victim_hotkey=args.relay_victim_hotkey or None,
    )
    server = build_axon_http_server(node, host=args.host, port=args.port)
    bound_host, bound_port = server.server_address[0], int(server.server_address[1])

    ready_info = {
        "status": "listening",
        "host": bound_host,
        "port": bound_port,
        "url": f"http://{bound_host}:{bound_port}",
        "axon_hotkey": kp.ss58_hotkey,
        "label": args.seed,
        "adversary_mode": args.adversary_mode,
        "model_id": node.model.model_id,
    }
    if args.ready_file:
        with open(args.ready_file, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(ready_info, fh, indent=2)
    print(json.dumps(ready_info), flush=True)

    stop_flag = threading.Event()

    def _on_signal(_sig: int, _frame: Any) -> None:
        stop_flag.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
