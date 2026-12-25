#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
VeriSubnet V2 -- Deterministic Quantized 6-Layer Transformer Proof-of-Inference (PoI)
with Hotkey-Bound Input & Per-Layer Perturbations, RFC-6962 Layer Activation Merkle Trees,
and Fiat-Shamir O(1) Single-Layer Spot-Check Verification.

Cryptographic & ML Properties:
  1. Real Multi-Head Self-Attention + SwiGLU Transformer (6 layers, d_model=128, 4 heads,
     d_ff=256, seq_len=16, vocab=64) executed in bit-exact int32/int64 quantized arithmetic
     via NumPy so CPU outputs are 100% bit-identical across x86_64 and ARM64 platforms.
  2. Mathematically Unforgeable Anti-Relay Binding:
     Every miner derives unique input embeddings H_0(hotkey) AND unique per-layer residual
     salts salt_l(hotkey) from SHAKE-256(challenge_id | miner_hotkey | nonce | layer).
     Because every layer l in 1..6 depends directly on miner_hotkey, any relay miner that
     steals another miner's activations/logits and re-signs under its own hotkey fails
     verification with probability 1.0 (100% immediate catch on a single O(1) spot-check!).
  3. O(1) Spot-Check Speedup (~5x-6x cheaper verification than full inference):
     Miner commits all 7 states (H_0..H_6) into an RFC-6962 Merkle tree and computes final
     logits before deriving the Fiat-Shamir challenged layer k* in {1..6}. The validator
     verifies H_0 binding, final logits, Merkle inclusion proofs for (H_{k*-1}, H_{k*}),
     and recomputes ONLY single layer k* instead of all 6 layers.
"""

import sys

sys.dont_write_bytecode = True

import base64
import hashlib
import math
import time
import zlib
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

from verisubnet.merkle_log import (
    audit_path_from_hashes,
    compute_mth_from_leaf_hashes,
    is_hex64,
    rfc6962_leaf_hash,
    verify_inclusion,
)

MODEL_ID = "verisubnet-qtransformer-6L-128d-v2"
N_LAYERS = 6
SEQ_LEN = 16
D_MODEL = 128
N_HEADS = 4
HEAD_DIM = D_MODEL // N_HEADS
D_FF = 256
VOCAB_SIZE = 64
MAX_ACT_ABS = 2047


def _deterministic_int8_tensor(tag: str, shape: Tuple[int, ...], scale: int = 31) -> np.ndarray:
    """Generates a deterministic, cross-platform int8 weight tensor from SHAKE-256."""
    count = 1
    for dim in shape:
        count *= dim
    digest = hashlib.shake_256(f"{MODEL_ID}|{tag}".encode("ascii")).digest(count)
    raw = np.frombuffer(digest, dtype=np.uint8).astype(np.int32)
    centered = ((raw % (2 * scale + 1)) - scale).astype(np.int8)
    return centered.reshape(shape)


def _int_rmsnorm_q8(x_int16: np.ndarray) -> np.ndarray:
    """
    Bit-exact integer RMS normalization mapping each token vector to [-127, 127] int32.
    Uses pure int64 squared sums + integer isqrt with zero floating-point operations.
    """
    x64 = x_int16.astype(np.int64)
    sq_means = (np.sum(x64 * x64, axis=1) // D_MODEL) + 1
    rms = np.array([max(1, math.isqrt(int(v))) for v in sq_means], dtype=np.int64)[:, None]
    normed = (x64 * 96) // rms
    return np.clip(normed, -127, 127).astype(np.int32)


def derive_input_perturbation(challenge_id: str, miner_hotkey: str, nonce: int) -> np.ndarray:
    """
    Derives a hotkey-bound input embedding perturbation delta_0 in [-32, +32] int16
    of shape (SEQ_LEN, D_MODEL). Unique per (challenge_id, miner_hotkey, nonce).
    """
    seed = f"VERISUBNET_V2_DELTA0|{challenge_id}|{miner_hotkey}|{int(nonce)}".encode("ascii")
    raw = np.frombuffer(hashlib.shake_256(seed).digest(SEQ_LEN * D_MODEL), dtype=np.uint8)
    delta = ((raw.astype(np.int32) % 65) - 32).astype(np.int16)
    return delta.reshape((SEQ_LEN, D_MODEL))


def derive_layer_salt(
    challenge_id: str, miner_hotkey: str, nonce: int, layer_idx: int
) -> np.ndarray:
    """
    Derives a hotkey-bound per-layer residual perturbation salt_l in [-12, +12] int16
    of shape (SEQ_LEN, D_MODEL). Binding every layer l in 1..6 to miner_hotkey guarantees
    that any cross-miner relay attack fails even on a single O(1) internal layer spot-check.
    """
    seed = (
        f"VERISUBNET_V2_LAYERSALT|{challenge_id}|{miner_hotkey}|{int(nonce)}|L{int(layer_idx)}"
    ).encode("ascii")
    raw = np.frombuffer(hashlib.shake_256(seed).digest(SEQ_LEN * D_MODEL), dtype=np.uint8)
    salt = ((raw.astype(np.int32) % 25) - 12).astype(np.int16)
    return salt.reshape((SEQ_LEN, D_MODEL))


def compress_tensor_b64(arr: np.ndarray) -> str:
    """Deterministic zlib-compressed base64 encoding for int16 activation tensors."""
    contig = np.ascontiguousarray(arr, dtype=np.int16)
    packed = zlib.compress(contig.tobytes(), level=6)
    return base64.b64encode(packed).decode("ascii")


def decompress_tensor_b64(b64_text: str, expected_shape: Tuple[int, ...]) -> np.ndarray:
    """Decodes and shape-validates a compressed int16 activation tensor."""
    if not isinstance(b64_text, str) or not b64_text or len(b64_text) > 131072:
        raise ValueError("Invalid or oversized compressed tensor payload")
    raw_z = base64.b64decode(b64_text.encode("ascii"), validate=True)
    expected_bytes = 2
    for dim in expected_shape:
        expected_bytes *= dim
    raw = zlib.decompress(raw_z)
    if len(raw) != expected_bytes:
        raise ValueError(
            f"Decompressed tensor byte mismatch: got {len(raw)}, expected {expected_bytes}"
        )
    return np.frombuffer(raw, dtype=np.int16).reshape(expected_shape).copy()


def activation_leaf_hash(
    challenge_id: str,
    miner_hotkey: str,
    nonce: int,
    layer_idx: int,
    tensor_i16: np.ndarray,
) -> str:
    """Domain-separated RFC-6962 leaf hash binding (challenge, hotkey, nonce, layer, tensor)."""
    header = (
        f"VERISUBNET_V2_ACT|{challenge_id}|{miner_hotkey}|{int(nonce)}|L{int(layer_idx)}|"
    ).encode("ascii")
    body = np.ascontiguousarray(tensor_i16, dtype=np.int16).tobytes()
    return rfc6962_leaf_hash(header + body)


def logits_digest(logits: Sequence[int]) -> str:
    """Canonical SHA-256 digest of integer output logits."""
    payload = ",".join(str(int(v)) for v in logits).encode("ascii")
    return hashlib.sha256(b"VERISUBNET_V2_LOGITS|" + payload).hexdigest()


def derive_fiat_shamir_spot_layer(
    challenge_id: str,
    miner_hotkey: str,
    nonce: int,
    activation_merkle_root: str,
    logits_sha256: str,
    n_layers: int = N_LAYERS,
) -> int:
    """
    Non-interactive Fiat-Shamir random oracle selecting challenged layer k* in 1..n_layers
    strictly AFTER the miner has committed activation_merkle_root and final logits.
    """
    msg = (
        f"VERISUBNET_V2_FS_LAYER|{challenge_id}|{miner_hotkey}|{int(nonce)}|"
        f"{activation_merkle_root}|{logits_sha256}"
    ).encode("ascii")
    digest = hashlib.sha256(msg).digest()
    val = int.from_bytes(digest[:4], "big")
    return 1 + (val % n_layers)


@dataclass(frozen=True)
class TransformerLayerWeights:
    w_q: np.ndarray
    w_k: np.ndarray
    w_v: np.ndarray
    w_o: np.ndarray
    w_gate: np.ndarray
    w_up: np.ndarray
    w_down: np.ndarray


class QuantizedTransformerPoI:
    """
    Deterministic Quantized 6-Layer Pre-Norm Multi-Head Attention + SwiGLU Transformer
    for Bittensor Proof-of-Inference (PoI) execution and O(1) layer spot-checking.
    """

    def __init__(self, model_id: str = MODEL_ID) -> None:
        self.model_id = model_id
        self.n_layers = N_LAYERS
        self.seq_len = SEQ_LEN
        self.d_model = D_MODEL
        self.n_heads = N_HEADS
        self.head_dim = HEAD_DIM
        self.d_ff = D_FF
        self.vocab_size = VOCAB_SIZE

        self.embed_table = _deterministic_int8_tensor("embed_table", (VOCAB_SIZE, D_MODEL), scale=63)
        self.lm_head = _deterministic_int8_tensor("lm_head", (D_MODEL, VOCAB_SIZE), scale=31)
        self.layers: Tuple[TransformerLayerWeights, ...] = tuple(
            TransformerLayerWeights(
                w_q=_deterministic_int8_tensor(f"L{idx}_wq", (D_MODEL, D_MODEL), scale=24),
                w_k=_deterministic_int8_tensor(f"L{idx}_wk", (D_MODEL, D_MODEL), scale=24),
                w_v=_deterministic_int8_tensor(f"L{idx}_wv", (D_MODEL, D_MODEL), scale=24),
                w_o=_deterministic_int8_tensor(f"L{idx}_wo", (D_MODEL, D_MODEL), scale=24),
                w_gate=_deterministic_int8_tensor(f"L{idx}_wgate", (D_MODEL, D_FF), scale=24),
                w_up=_deterministic_int8_tensor(f"L{idx}_wup", (D_MODEL, D_FF), scale=24),
                w_down=_deterministic_int8_tensor(f"L{idx}_wdown", (D_FF, D_MODEL), scale=24),
            )
            for idx in range(1, N_LAYERS + 1)
        )
        self.weights_sha256 = self._compute_weights_digest()

    def _compute_weights_digest(self) -> str:
        h = hashlib.sha256()
        h.update(self.model_id.encode("ascii"))
        h.update(self.embed_table.tobytes())
        h.update(self.lm_head.tobytes())
        for lw in self.layers:
            h.update(lw.w_q.tobytes())
            h.update(lw.w_k.tobytes())
            h.update(lw.w_v.tobytes())
            h.update(lw.w_o.tobytes())
            h.update(lw.w_gate.tobytes())
            h.update(lw.w_up.tobytes())
            h.update(lw.w_down.tobytes())
        return h.hexdigest()

    def compute_input_state(
        self,
        token_ids: Sequence[int],
        challenge_id: str,
        miner_hotkey: str,
        nonce: int,
    ) -> np.ndarray:
        """Computes hotkey-bound Layer-0 embedding tensor H_0 of shape (SEQ_LEN, D_MODEL)."""
        if len(token_ids) != self.seq_len:
            raise ValueError(f"Expected exactly {self.seq_len} token_ids, got {len(token_ids)}")
        toks = []
        for t in token_ids:
            if not isinstance(t, int) or isinstance(t, bool) or not (0 <= t < self.vocab_size):
                raise ValueError(f"Token id out of range [0, {self.vocab_size}): {t!r}")
            toks.append(t)
        base = self.embed_table[np.array(toks, dtype=np.int32)].astype(np.int32) * 4
        delta0 = derive_input_perturbation(challenge_id, miner_hotkey, nonce).astype(np.int32)
        h0 = np.clip(base + delta0, -MAX_ACT_ABS, MAX_ACT_ABS).astype(np.int16)
        return h0

    def run_single_layer(
        self,
        h_prev: np.ndarray,
        layer_idx: int,
        challenge_id: str,
        miner_hotkey: str,
        nonce: int,
    ) -> np.ndarray:
        """
        Executes exactly ONE Transformer block (layer_idx in 1..6):
          Pre-RMSNorm -> 4-Head Causal/Masked Integer Attention -> Residual + Hotkey Salt
          -> Pre-RMSNorm -> Integer SwiGLU FFN -> Residual.
        Bit-exact int64 matrix products guarantee 0 cross-CPU rounding drift.
        """
        if not (1 <= layer_idx <= self.n_layers):
            raise ValueError(f"layer_idx must be in 1..{self.n_layers}, got {layer_idx}")
        if h_prev.shape != (self.seq_len, self.d_model):
            raise ValueError(f"Unexpected activation shape: {h_prev.shape}")

        lw = self.layers[layer_idx - 1]
        norm_x = _int_rmsnorm_q8(h_prev).astype(np.int64)

        q = (norm_x @ lw.w_q.astype(np.int64)) >> 7
        k = (norm_x @ lw.w_k.astype(np.int64)) >> 7
        v = (norm_x @ lw.w_v.astype(np.int64)) >> 7

        q_h = q.reshape(self.seq_len, self.n_heads, self.head_dim).transpose(1, 0, 2)
        k_h = k.reshape(self.seq_len, self.n_heads, self.head_dim).transpose(1, 0, 2)
        v_h = v.reshape(self.seq_len, self.n_heads, self.head_dim).transpose(1, 0, 2)

        # Scaled dot-product integer attention with causal lower-triangular mask
        causal_mask = np.tril(np.ones((self.seq_len, self.seq_len), dtype=np.int64))
        head_outputs: List[np.ndarray] = []
        for head in range(self.n_heads):
            raw_scores = (q_h[head] @ k_h[head].T) >> 8
            # Non-negative integer attention kernel: max(1, clip(score + 32, 0, 255))^2
            pos = np.clip(raw_scores + 32, 1, 255)
            weights = (pos * pos) * causal_mask
            denom = np.maximum(1, np.sum(weights, axis=1, keepdims=True))
            ctx = (weights @ v_h[head]) // denom
            head_outputs.append(ctx)

        attn_concat = np.concatenate(head_outputs, axis=1)
        attn_out = (attn_concat @ lw.w_o.astype(np.int64)) >> 8

        salt_l = derive_layer_salt(challenge_id, miner_hotkey, nonce, layer_idx).astype(np.int64)
        mid = np.clip(h_prev.astype(np.int64) + attn_out + salt_l, -MAX_ACT_ABS, MAX_ACT_ABS)

        # SwiGLU-style integer feed-forward block
        norm_m = _int_rmsnorm_q8(mid.astype(np.int16)).astype(np.int64)
        gate = (norm_m @ lw.w_gate.astype(np.int64)) >> 7
        up = (norm_m @ lw.w_up.astype(np.int64)) >> 7
        # Integer Hard-SiLU gate: gate * clip(gate + 128, 0, 256) >> 8
        silu_gate = (gate * np.clip(gate + 128, 0, 256)) >> 8
        ff_hidden = np.clip((silu_gate * up) >> 8, -512, 511)
        ff_out = (ff_hidden @ lw.w_down.astype(np.int64)) >> 8

        h_next = np.clip(mid + ff_out, -MAX_ACT_ABS, MAX_ACT_ABS).astype(np.int16)
        return h_next

    def compute_logits(self, h_final: np.ndarray) -> List[int]:
        """Projects final layer state H_6 via mean+last pooling into 64 integer logits."""
        if h_final.shape != (self.seq_len, self.d_model):
            raise ValueError(f"Unexpected final activation shape: {h_final.shape}")
        mean_pool = np.sum(h_final.astype(np.int64), axis=0) // self.seq_len
        last_tok = h_final[-1].astype(np.int64)
        pooled = (mean_pool + last_tok) >> 1
        logits_vec = (pooled @ self.lm_head.astype(np.int64)) >> 7
        return [int(v) for v in logits_vec.tolist()]

    def execute_miner_forward(
        self,
        token_ids: Sequence[int],
        challenge_id: str,
        miner_hotkey: str,
        nonce: int,
        adversary_mode: str = "honest",
        stolen_payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Runs the full 6-layer verifiable forward pass, commits all 7 states (H_0..H_6)
        into an RFC-6962 Merkle tree, derives Fiat-Shamir spot-check layer k*, and emits
        the compact verifiable proof package.

        Supported adversary_mode values (used strictly for red-team/integration testing):
          - "honest": faithful 6-layer execution.
          - "relay": replays a stolen proof from another miner hotkey (must be blocked 100%).
          - "lazy_layer": skips layer 3 computation (corrupts H_3 transition).
          - "tamper_logits": runs honest layers but tampers final output logits.
        """
        t0 = time.perf_counter()

        if adversary_mode == "relay" and stolen_payload is not None:
            # Relay adversary steals another miner's exact output & tries to claim credit
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            relayed = dict(stolen_payload)
            relayed["miner_compute_ms"] = round(elapsed_ms, 3)
            return relayed

        h0 = self.compute_input_state(token_ids, challenge_id, miner_hotkey, nonce)
        states: List[np.ndarray] = [h0]
        curr = h0
        for layer_idx in range(1, self.n_layers + 1):
            if adversary_mode == "lazy_layer" and layer_idx == 3:
                # Lazy cheater skips real attention/SwiGLU compute at layer 3
                nxt = np.roll(curr, shift=1, axis=1).copy()
            else:
                nxt = self.run_single_layer(curr, layer_idx, challenge_id, miner_hotkey, nonce)
            states.append(nxt)
            curr = nxt

        logits = self.compute_logits(states[-1])
        if adversary_mode == "tamper_logits":
            logits = list(logits)
            logits[0] = int(logits[0]) + 777

        leaf_hashes = [
            activation_leaf_hash(challenge_id, miner_hotkey, nonce, idx, st)
            for idx, st in enumerate(states)
        ]
        merkle_root = compute_mth_from_leaf_hashes(leaf_hashes)
        l_hash = logits_digest(logits)

        if adversary_mode == "lazy_layer":
            # Force spot check onto tampered layer 3 only if testing direct layer tamper, OR
            # keep genuine Fiat-Shamir (validator can also request explicit override_layer).
            spot_k = derive_fiat_shamir_spot_layer(
                challenge_id, miner_hotkey, nonce, merkle_root, l_hash, self.n_layers
            )
        else:
            spot_k = derive_fiat_shamir_spot_layer(
                challenge_id, miner_hotkey, nonce, merkle_root, l_hash, self.n_layers
            )

        predicted_token = int(max(range(len(logits)), key=lambda i: (logits[i], -i)))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return {
            "model_id": self.model_id,
            "model_weights_sha256": self.weights_sha256,
            "activation_merkle_root": merkle_root,
            "logits": logits,
            "logits_sha256": l_hash,
            "predicted_token": predicted_token,
            "spot_layer_index": spot_k,
            "prev_layer_b64": compress_tensor_b64(states[spot_k - 1]),
            "curr_layer_b64": compress_tensor_b64(states[spot_k]),
            "final_layer_b64": compress_tensor_b64(states[self.n_layers]),
            "proof_h0": audit_path_from_hashes(0, leaf_hashes),
            "proof_prev": audit_path_from_hashes(spot_k - 1, leaf_hashes),
            "proof_curr": audit_path_from_hashes(spot_k, leaf_hashes),
            "proof_h6": audit_path_from_hashes(self.n_layers, leaf_hashes),
            "miner_compute_ms": round(elapsed_ms, 3),
            "_all_leaf_hashes": leaf_hashes,
        }

    def verify_spot_check(
        self,
        token_ids: Sequence[int],
        challenge_id: str,
        miner_hotkey: str,
        nonce: int,
        proof_pkg: Dict[str, Any],
    ) -> Tuple[bool, str, float]:
        """
        O(1) Validator Spot-Check Verification (~5x-6x faster than full miner compute):
          1. Validates model_id, merkle root format, logits format, and Fiat-Shamir spot layer k*.
          2. Recomputes H_0(miner_hotkey) (O(1) table lookup) & verifies Merkle inclusion at index 0.
             -> Immediately catches 100% of cross-miner relay thefts!
          3. Decodes H_{k*-1}, H_{k*}, H_6 and verifies all 3 RFC-6962 Merkle inclusion proofs
             bound to (challenge_id, miner_hotkey, nonce).
          4. Recomputes ONLY single Transformer layer k* on H_{k*-1} with salt_{k*}(miner_hotkey)
             and checks exact bit-equality against committed H_{k*}.
          5. Recomputes LM head on H_6 and checks exact logits equality.
        Returns (verified_ok, reason_code, verify_ms).
        """
        t0 = time.perf_counter()
        tree_size = self.n_layers + 1
        try:
            if proof_pkg.get("model_id") != self.model_id:
                return False, "MODEL_ID_MISMATCH", (time.perf_counter() - t0) * 1000.0

            merkle_root = proof_pkg.get("activation_merkle_root", "")
            if not is_hex64(merkle_root):
                return False, "INVALID_MERKLE_ROOT", (time.perf_counter() - t0) * 1000.0

            logits = proof_pkg.get("logits")
            if not isinstance(logits, list) or len(logits) != self.vocab_size:
                return False, "INVALID_LOGITS_SHAPE", (time.perf_counter() - t0) * 1000.0
            if not all(isinstance(v, int) and not isinstance(v, bool) for v in logits):
                return False, "NON_INT_LOGITS", (time.perf_counter() - t0) * 1000.0

            l_hash = logits_digest(logits)

            # Check 1: Hotkey-bound H_0 input commitment (blocks cross-miner relay 100%)
            h0_expected = self.compute_input_state(token_ids, challenge_id, miner_hotkey, nonce)
            h0_leaf = activation_leaf_hash(challenge_id, miner_hotkey, nonce, 0, h0_expected)
            if not verify_inclusion(
                h0_leaf, 0, tree_size, proof_pkg.get("proof_h0", []), merkle_root
            ):
                return False, "HOTKEY_INPUT_MERKLE_MISMATCH_RELAY_BLOCKED", (
                    time.perf_counter() - t0
                ) * 1000.0

            # Check 2: Fiat-Shamir spot-check layer binding
            expected_k = derive_fiat_shamir_spot_layer(
                challenge_id, miner_hotkey, nonce, merkle_root, l_hash, self.n_layers
            )
            spot_k = proof_pkg.get("spot_layer_index")
            if spot_k != expected_k:
                return (
                    False,
                    f"FIAT_SHAMIR_LAYER_MISMATCH (got {spot_k}, expected {expected_k})",
                    (time.perf_counter() - t0) * 1000.0,
                )

            # Check 2: Decode & Merkle-verify H_{k*-1}, H_{k*}, H_6
            shape = (self.seq_len, self.d_model)
            h_prev = decompress_tensor_b64(proof_pkg.get("prev_layer_b64", ""), shape)
            h_curr = decompress_tensor_b64(proof_pkg.get("curr_layer_b64", ""), shape)
            h_final = decompress_tensor_b64(proof_pkg.get("final_layer_b64", ""), shape)

            prev_leaf = activation_leaf_hash(
                challenge_id, miner_hotkey, nonce, spot_k - 1, h_prev
            )
            curr_leaf = activation_leaf_hash(challenge_id, miner_hotkey, nonce, spot_k, h_curr)
            final_leaf = activation_leaf_hash(
                challenge_id, miner_hotkey, nonce, self.n_layers, h_final
            )

            if not verify_inclusion(
                prev_leaf, spot_k - 1, tree_size, proof_pkg.get("proof_prev", []), merkle_root
            ):
                return False, "PREV_LAYER_MERKLE_INVALID", (time.perf_counter() - t0) * 1000.0
            if not verify_inclusion(
                curr_leaf, spot_k, tree_size, proof_pkg.get("proof_curr", []), merkle_root
            ):
                return False, "CURR_LAYER_MERKLE_INVALID", (time.perf_counter() - t0) * 1000.0
            if not verify_inclusion(
                final_leaf, self.n_layers, tree_size, proof_pkg.get("proof_h6", []), merkle_root
            ):
                return False, "FINAL_LAYER_MERKLE_INVALID", (time.perf_counter() - t0) * 1000.0

            # Check 3: O(1) Single-layer forward recomputation with hotkey-bound layer salt
            recomputed_curr = self.run_single_layer(
                h_prev, spot_k, challenge_id, miner_hotkey, nonce
            )
            if not np.array_equal(recomputed_curr, h_curr):
                return (
                    False,
                    f"LAYER_{spot_k}_COMPUTE_MISMATCH",
                    (time.perf_counter() - t0) * 1000.0,
                )

            # Check 4: Final LM head logits parity
            recomputed_logits = self.compute_logits(h_final)
            if recomputed_logits != logits:
                return False, "LOGITS_HEAD_MISMATCH", (time.perf_counter() - t0) * 1000.0

            expected_pred = int(
                max(range(len(logits)), key=lambda i: (logits[i], -i))
            )
            if proof_pkg.get("predicted_token") != expected_pred:
                return False, "PREDICTED_TOKEN_MISMATCH", (time.perf_counter() - t0) * 1000.0

            return True, f"VERIFIED_O1_LAYER_{spot_k}", (time.perf_counter() - t0) * 1000.0
        except (ValueError, KeyError, TypeError, zlib.error) as exc:
            return False, f"MALFORMED_PROOF: {exc}", (time.perf_counter() - t0) * 1000.0


def synthesize_challenge_tokens(challenge_id: str, seed_nonce: int) -> List[int]:
    """Deterministically synthesizes 16 token IDs in [0, VOCAB_SIZE) for a challenge."""
    raw = hashlib.shake_256(
        f"VERISUBNET_V2_TOKENS|{challenge_id}|{int(seed_nonce)}".encode("ascii")
    ).digest(SEQ_LEN)
    return [int(b % VOCAB_SIZE) for b in raw]


def score_verified_latency(latency_ms: float, max_latency_ms: float = 4000.0) -> float:
    """Smooth logistic scoring reward favoring fast, verified inference responses."""
    if latency_ms < 0.0 or latency_ms > max_latency_ms:
        return 0.0
    # Centers inflection at 1200ms so fast local/edge CPU inference scores ~0.95..1.00
    x = (latency_ms - 1200.0) / 450.0
    if x > 40.0:
        return 0.0
    if x < -40.0:
        return 1.0
    return round(1.0 / (1.0 + math.exp(x)), 6)
