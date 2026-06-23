"""
pqchat.session — the encrypted application channel for one peer link.

A `SecureSession` wraps a `HandshakeResult` into a duplex AEAD channel with
per-message forward secrecy (two `SymmetricRatchet`s) and optional length
padding to blunt traffic-size analysis.

Record format (the plaintext sealed by the AEAD):
    plaintext = AppMessage.encode() , optionally padded to a multiple of
                `pad_block` using a 2-byte length prefix + zero padding.
AEAD associated data binds the direction label and sequence number so records
cannot be reflected or reordered without detection.

`seal` returns a RECORD frame **body** (the encoded `Record`); the Node ships it
with ``connection.send_frame(MsgType.RECORD, body)`` so there is no double
framing. `open` consumes that same RECORD frame body and returns the
`AppMessage`. A failed `open` raises `SessionError` and the caller must close the
connection.
"""

from __future__ import annotations

from . import crypto
from .handshake import HandshakeResult
from .protocol import AppMessage, Record
from .ratchet import SymmetricRatchet


class SessionError(Exception):
    """Decryption/authentication failed or sequence desynchronised."""


class SecureSession:
    def __init__(self, result: HandshakeResult, *, pad_block: int = 0):
        self.result = result
        self.pad_block = pad_block
        self._aead = result.suite.aead()
        self._send = SymmetricRatchet(result.send_key, result.send_nonce_base)
        self._recv = SymmetricRatchet(result.recv_key, result.recv_nonce_base)
        # Direction labels bound into the AEAD AAD per record.
        self._send_label = b"i2r" if result.is_initiator else b"r2i"
        self._recv_label = b"r2i" if result.is_initiator else b"i2r"

    @property
    def peer_identity(self):
        return self.result.peer_identity

    @property
    def peer_nickname(self) -> str:
        return self.result.peer_nickname

    def _aad(self, counter: int, label: bytes) -> bytes:
        return crypto.sha256(
            crypto.PROTOCOL_LABEL,
            b"rec",
            self.result.transcript_hash,
            counter.to_bytes(8, "big"),
            label,
        )

    def _pad(self, pt: bytes) -> bytes:
        if self.pad_block <= 0:
            return pt
        # 4-byte big-endian original length + payload, zero-padded to a block.
        # 4 bytes spans any record up to the 16 MiB frame cap (a 2-byte prefix
        # capped records at 64 KiB and broke file-transfer chunks).
        prefixed = len(pt).to_bytes(4, "big") + pt
        rem = len(prefixed) % self.pad_block
        if rem:
            prefixed += b"\x00" * (self.pad_block - rem)
        return prefixed

    def _unpad(self, padded: bytes) -> bytes:
        if self.pad_block <= 0:
            return padded
        if len(padded) < 4:
            raise SessionError("padded record too short")
        n = int.from_bytes(padded[:4], "big")
        if 4 + n > len(padded):
            raise SessionError("padding length out of range")
        return padded[4 : 4 + n]

    def seal(self, msg: AppMessage) -> bytes:
        """Encrypt `msg` and return a RECORD frame body (encoded `Record`).

        Ship via ``connection.send_frame(MsgType.RECORD, seal(msg))``.
        """
        padded = self._pad(msg.encode())
        message_key, nonce, counter = self._send.next_key()
        aad = self._aad(counter, self._send_label)
        ct = self._aead.encrypt(message_key, nonce, padded, aad)
        return Record(counter, ct).encode()

    def open(self, record_frame_body: bytes) -> AppMessage:
        """Decrypt a RECORD frame body into an AppMessage. Raises SessionError."""
        try:
            record = Record.decode(record_frame_body)
        except ValueError as exc:
            raise SessionError(f"malformed record: {exc}") from exc

        message_key, nonce, counter = self._recv.next_key()
        if record.seq != counter:
            raise SessionError(
                f"sequence desync: got {record.seq}, expected {counter}"
            )
        aad = self._aad(counter, self._recv_label)
        try:
            padded = self._aead.decrypt(message_key, nonce, record.ciphertext, aad)
        except Exception as exc:  # InvalidTag and any other failure -> fail closed
            raise SessionError("record authentication failed") from exc

        pt = self._unpad(padded)
        try:
            return AppMessage.decode(pt)
        except ValueError as exc:
            raise SessionError(f"malformed plaintext: {exc}") from exc
