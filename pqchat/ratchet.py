"""
pqchat.ratchet — one-directional symmetric KDF ratchet for per-message forward
secrecy.

After the handshake, each direction owns a chain key. For every record we derive
a fresh message key and advance the chain:

    message_key_i = HKDF(chain_key_i, salt=b"", info=LABEL||"msg")
    nonce_i       = nonce_base XOR counter_i
    chain_key_i+1 = HKDF(chain_key_i, salt=b"", info=LABEL||"chain")

Deleting `chain_key_i` after use means a key compromised at step j cannot decrypt
records < j. Because PQChat runs over TCP (reliable, ordered), the two ends stay
in lock-step and no skipped-key storage is required: a decryption failure means
tampering or desync and tears the session down.
"""

from __future__ import annotations

from typing import Tuple

from . import crypto


class SymmetricRatchet:
    """Advances a chain key, yielding (message_key, nonce, counter) per step."""

    def __init__(self, chain_key: bytes, nonce_base: bytes):
        self.nonce_base = nonce_base
        self._chain_key = chain_key
        self.counter = 0

    def next_key(self) -> Tuple[bytes, bytes, int]:
        """Return (message_key, nonce, counter) and advance the chain by one."""
        counter = self.counter
        message_key = crypto.hkdf(
            self._chain_key, b"", crypto.PROTOCOL_LABEL + b" msg", 32
        )
        nonce = self.derive_nonce(self.nonce_base, counter)
        # Advance the chain and delete the consumed chain key (forward secrecy).
        self._chain_key = crypto.hkdf(
            self._chain_key, b"", crypto.PROTOCOL_LABEL + b" chain", 32
        )
        self.counter = counter + 1
        return message_key, nonce, counter

    @staticmethod
    def derive_nonce(nonce_base: bytes, counter: int) -> bytes:
        """12-byte nonce = nonce_base XOR big-endian counter."""
        base = int.from_bytes(nonce_base, "big")
        return (base ^ counter).to_bytes(12, "big")
