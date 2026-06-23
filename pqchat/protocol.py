"""
pqchat.protocol — wire format for PQChat.

Two layers live here:

1. **Outer framing** over the TCP stream. Every frame is::

       [ uint32 length ][ uint8 type ][ payload ... ]

   where `length` counts `type + payload`. `MsgType` distinguishes plaintext
   handshake messages from encrypted application records.

2. **Message bodies**. Handshake messages (HelloI/HelloR/AuthI/ConfirmR) are
   plaintext on the wire but authenticated by the handshake's signatures and
   key-confirmation MACs. After the handshake, all application data travels
   inside encrypted `Record` frames whose decrypted plaintext is an
   `AppMessage` — a generic ``(kind, headers, body)`` envelope so chat, file
   transfer, presence and control share one extensible format.

The encoding is a compact length-prefixed binary scheme (no base64/JSON bloat),
which matters because some payloads are large (SLH-DSA signatures up to ~50 KB).

This module is pure serialization: it performs no crypto and holds no keys.
"""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Dict, Tuple

PROTOCOL_VERSION = "PQChat/1"

# Hard cap on a single frame to bound memory use by a hostile peer (16 MiB).
MAX_FRAME_SIZE = 16 * 1024 * 1024


class MsgType(IntEnum):
    HELLO_I = 1     # initiator -> responder : opening hello
    HELLO_R = 2     # responder -> initiator : hello + KEM ciphertext + signature
    AUTH_I = 3      # initiator -> responder : KEM ciphertext + signature + confirm
    CONFIRM_R = 4   # responder -> initiator : key-confirmation MAC
    RECORD = 16     # either direction      : encrypted application record
    ERROR = 17      # either direction      : plaintext error / close reason


class AppKind(IntEnum):
    """Kind tag for the decrypted application payload (inside a Record)."""

    TEXT = 1         # a chat message            body = utf-8 text
    FILE_OFFER = 2   # propose a file transfer   headers describe it
    FILE_CHUNK = 3   # one chunk of file data    body = raw bytes
    FILE_ACK = 4     # acknowledge a chunk/offer
    FILE_CANCEL = 5  # abort a transfer
    PRESENCE = 6     # roster / who-is-here gossip
    NICK = 7         # nickname announcement / change
    LEAVE = 8        # graceful departure
    PING = 9         # liveness keepalive
    PONG = 10


# ---------------------------------------------------------------------------
# Low-level length-prefixed binary reader / writer
# ---------------------------------------------------------------------------
class Writer:
    """Builds a binary buffer of length-prefixed fields."""

    def __init__(self) -> None:
        self._parts: list[bytes] = []

    def u8(self, v: int) -> "Writer":
        self._parts.append(struct.pack("!B", v))
        return self

    def u16(self, v: int) -> "Writer":
        self._parts.append(struct.pack("!H", v))
        return self

    def u32(self, v: int) -> "Writer":
        self._parts.append(struct.pack("!I", v))
        return self

    def u64(self, v: int) -> "Writer":
        self._parts.append(struct.pack("!Q", v))
        return self

    def bytes(self, b: bytes) -> "Writer":
        """A uint32 length prefix followed by the raw bytes."""
        self._parts.append(struct.pack("!I", len(b)))
        self._parts.append(b)
        return self

    def text(self, s: str) -> "Writer":
        return self.bytes(s.encode("utf-8"))

    def headers(self, h: Dict[str, str]) -> "Writer":
        self.u16(len(h))
        for k, v in h.items():
            self.text(k).text(v)
        return self

    def getvalue(self) -> bytes:
        return b"".join(self._parts)


class Reader:
    """Parses the format produced by `Writer`. Raises ValueError on underrun."""

    def __init__(self, buf: bytes) -> None:
        self._b = buf
        self._o = 0

    def _need(self, n: int) -> None:
        if self._o + n > len(self._b):
            raise ValueError("truncated message")

    def u8(self) -> int:
        self._need(1); v = self._b[self._o]; self._o += 1; return v

    def u16(self) -> int:
        self._need(2); v = struct.unpack_from("!H", self._b, self._o)[0]; self._o += 2; return v

    def u32(self) -> int:
        self._need(4); v = struct.unpack_from("!I", self._b, self._o)[0]; self._o += 4; return v

    def u64(self) -> int:
        self._need(8); v = struct.unpack_from("!Q", self._b, self._o)[0]; self._o += 8; return v

    def bytes(self) -> bytes:
        n = self.u32()
        self._need(n); v = self._b[self._o : self._o + n]; self._o += n; return v

    def text(self) -> str:
        return self.bytes().decode("utf-8")

    def headers(self) -> Dict[str, str]:
        n = self.u16()
        return {self.text(): self.text() for _ in range(n)}

    def at_end(self) -> bool:
        return self._o == len(self._b)


# ---------------------------------------------------------------------------
# Outer frame codec
# ---------------------------------------------------------------------------
def encode_frame(msg_type: int, body: bytes) -> bytes:
    """Serialize one outer frame: uint32 length, uint8 type, body."""
    if len(body) + 1 > MAX_FRAME_SIZE:
        raise ValueError("frame too large")
    return struct.pack("!I", len(body) + 1) + struct.pack("!B", msg_type) + body


async def read_frame(reader: asyncio.StreamReader) -> Tuple[int, bytes]:
    """Read exactly one frame from a stream. Returns (msg_type, body).

    Raises asyncio.IncompleteReadError on clean EOF, ValueError on a bad frame.
    """
    header = await reader.readexactly(4)
    (length,) = struct.unpack("!I", header)
    if length < 1 or length > MAX_FRAME_SIZE:
        raise ValueError(f"illegal frame length {length}")
    payload = await reader.readexactly(length)
    return payload[0], payload[1:]


# ---------------------------------------------------------------------------
# Handshake messages
# ---------------------------------------------------------------------------
@dataclass
class HelloI:
    """Initiator's opening hello (plaintext, authenticated later by AuthI sig)."""

    version: str
    suite_id: str
    room: str
    nickname: str
    identity_pubkey: bytes        # long-term signature public key
    eph_kem_pubkey: bytes         # fresh per session -> forward secrecy
    nonce: bytes                  # 32 random bytes
    psk_required: bool            # initiator demands a room passphrase

    def encode(self) -> bytes:
        return (
            Writer().text(self.version).text(self.suite_id).text(self.room)
            .text(self.nickname).bytes(self.identity_pubkey)
            .bytes(self.eph_kem_pubkey).bytes(self.nonce)
            .u8(1 if self.psk_required else 0).getvalue()
        )

    @classmethod
    def decode(cls, b: bytes) -> "HelloI":
        r = Reader(b)
        msg = cls(r.text(), r.text(), r.text(), r.text(), r.bytes(),
                  r.bytes(), r.bytes(), bool(r.u8()))
        if not r.at_end():
            raise ValueError("trailing bytes in HelloI")
        return msg


@dataclass
class HelloR:
    """Responder's hello: own keys + KEM ciphertext to initiator + signature."""

    version: str
    suite_id: str
    room: str
    nickname: str
    identity_pubkey: bytes
    eph_kem_pubkey: bytes
    nonce: bytes
    psk_required: bool
    kem_ciphertext: bytes         # encapsulation against HelloI.eph_kem_pubkey
    signature: bytes              # over the transcript (see handshake.py)

    def core(self) -> bytes:
        """Signed/transcript-bound portion (everything except the signature)."""
        return (
            Writer().text(self.version).text(self.suite_id).text(self.room)
            .text(self.nickname).bytes(self.identity_pubkey)
            .bytes(self.eph_kem_pubkey).bytes(self.nonce)
            .u8(1 if self.psk_required else 0).bytes(self.kem_ciphertext).getvalue()
        )

    def encode(self) -> bytes:
        return Writer().bytes(self.core()).bytes(self.signature).getvalue()

    @classmethod
    def decode(cls, b: bytes) -> "HelloR":
        outer = Reader(b)
        core = outer.bytes()
        signature = outer.bytes()
        if not outer.at_end():
            raise ValueError("trailing bytes in HelloR")
        r = Reader(core)
        msg = cls(r.text(), r.text(), r.text(), r.text(), r.bytes(), r.bytes(),
                  r.bytes(), bool(r.u8()), r.bytes(), signature)
        if not r.at_end():
            raise ValueError("trailing bytes in HelloR core")
        return msg


@dataclass
class AuthI:
    """Initiator's KEM ciphertext to responder + identity signature + confirm MAC."""

    kem_ciphertext: bytes         # encapsulation against HelloR.eph_kem_pubkey
    signature: bytes              # over the full transcript
    confirm: bytes                # key-confirmation MAC (binds PSK + key schedule)

    def encode(self) -> bytes:
        return (Writer().bytes(self.kem_ciphertext).bytes(self.signature)
                .bytes(self.confirm).getvalue())

    @classmethod
    def decode(cls, b: bytes) -> "AuthI":
        r = Reader(b)
        msg = cls(r.bytes(), r.bytes(), r.bytes())
        if not r.at_end():
            raise ValueError("trailing bytes in AuthI")
        return msg


@dataclass
class ConfirmR:
    """Responder's final key-confirmation MAC."""

    confirm: bytes

    def encode(self) -> bytes:
        return Writer().bytes(self.confirm).getvalue()

    @classmethod
    def decode(cls, b: bytes) -> "ConfirmR":
        r = Reader(b)
        msg = cls(r.bytes())
        if not r.at_end():
            raise ValueError("trailing bytes in ConfirmR")
        return msg


# ---------------------------------------------------------------------------
# Encrypted application records
# ---------------------------------------------------------------------------
@dataclass
class Record:
    """An encrypted application record carried in a RECORD frame.

    `seq` is a monotonically increasing per-direction counter; the AEAD nonce is
    derived from it (see session.py), so it is not transmitted separately. The
    ciphertext authenticates `seq` via the AEAD associated data.
    """

    seq: int
    ciphertext: bytes

    def encode(self) -> bytes:
        return Writer().u64(self.seq).bytes(self.ciphertext).getvalue()

    @classmethod
    def decode(cls, b: bytes) -> "Record":
        r = Reader(b)
        return cls(r.u64(), r.bytes())


@dataclass
class ErrorMsg:
    """Plaintext error / close notification."""

    code: int
    reason: str

    def encode(self) -> bytes:
        return Writer().u16(self.code).text(self.reason).getvalue()

    @classmethod
    def decode(cls, b: bytes) -> "ErrorMsg":
        r = Reader(b)
        return cls(r.u16(), r.text())


# ---------------------------------------------------------------------------
# Inner application payload (plaintext inside a decrypted Record)
# ---------------------------------------------------------------------------
@dataclass
class AppMessage:
    """Generic application payload: a kind tag, string headers, and a raw body.

    Examples:
        TEXT       headers={'id','ts'}                 body=utf-8 text
        FILE_OFFER headers={'file_id','name','size',
                            'chunks','sha256','ts'}     body=b''
        FILE_CHUNK headers={'file_id','index'}          body=chunk bytes
        PRESENCE   headers={'nick','fpr',...}           body=b''
    """

    kind: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def encode(self) -> bytes:
        return Writer().u8(self.kind).headers(self.headers).bytes(self.body).getvalue()

    @classmethod
    def decode(cls, b: bytes) -> "AppMessage":
        r = Reader(b)
        return cls(r.u8(), r.headers(), r.bytes())

    # convenience constructors -------------------------------------------------
    @classmethod
    def text(cls, msg_id: str, ts: int, body: str) -> "AppMessage":
        return cls(AppKind.TEXT, {"id": msg_id, "ts": str(ts)}, body.encode("utf-8"))
