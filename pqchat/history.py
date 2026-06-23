"""
pqchat.history — in-memory recent buffer plus optional encrypted transcript.

History is ephemeral by default. When `persist` is enabled, events are appended
to ``$PQCHAT_HOME/history/<room>.log`` encrypted with a key derived from the
node's long-term identity secret (so transcripts are readable only on this
machine with this identity):

    log_key = HKDF(identity_secret, salt=b"pqchat-history", info=room)
    each line = base64( nonce || AEAD_encrypt(log_key, nonce, json(event)) )

This keeps at-rest transcripts confidential without prompting for a separate
passphrase on every message.
"""

from __future__ import annotations

import base64
import json
import os
from collections import deque
from pathlib import Path
from typing import List, Optional

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import crypto
from .events import ChatEvent, EventKind

_NONCE_LEN = 12


class History:
    def __init__(
        self,
        room: str,
        *,
        persist: bool = False,
        identity_secret: Optional[bytes] = None,
        log_dir: Optional[Path] = None,
        max_recent: int = 500,
    ):
        self.room = room
        self.persist = persist
        self._recent: "deque[ChatEvent]" = deque(maxlen=max_recent)
        self._log_dir: Optional[Path] = Path(log_dir) if log_dir is not None else None
        self._log_key: Optional[bytes] = None

        if self.persist:
            if identity_secret is None or self._log_dir is None:
                raise ValueError("persist=True requires identity_secret and log_dir")
            self._log_key = crypto.hkdf(
                identity_secret,
                salt=b"pqchat-history",
                info=room.encode("utf-8"),
                length=32,
            )

    @property
    def _log_path(self) -> Optional[Path]:
        if self._log_dir is None:
            return None
        return self._log_dir / f"{self.room}.log"

    def append(self, event: ChatEvent) -> None:
        """Add to the in-memory buffer and, if persisting, encrypt+append to disk."""
        self._recent.append(event)
        if not self.persist or self._log_key is None or self._log_path is None:
            return

        json_bytes = json.dumps(self._to_dict(event)).encode("utf-8")
        nonce = os.urandom(_NONCE_LEN)
        ct = ChaCha20Poly1305(self._log_key).encrypt(nonce, json_bytes, b"")
        line = base64.b64encode(nonce + ct).decode("ascii")

        self._log_dir.mkdir(parents=True, exist_ok=True)  # type: ignore[union-attr]
        with open(self._log_path, "a", encoding="ascii") as f:
            f.write(line + "\n")

    def recent(self, n: int = 100) -> List[ChatEvent]:
        if n <= 0:
            return []
        items = list(self._recent)
        return items[-n:]

    def load(self) -> List[ChatEvent]:
        """Decrypt and return the persisted transcript (empty if none/disabled)."""
        if not self.persist or self._log_key is None or self._log_path is None:
            return []
        if not self._log_path.exists():
            return []

        aead = ChaCha20Poly1305(self._log_key)
        events: List[ChatEvent] = []
        with open(self._log_path, "r", encoding="ascii") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    blob = base64.b64decode(line, validate=True)
                    nonce, ct = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
                    if len(nonce) != _NONCE_LEN:
                        continue
                    plaintext = aead.decrypt(nonce, ct, b"")
                    data = json.loads(plaintext.decode("utf-8"))
                    events.append(self._from_dict(data))
                except Exception:
                    # skip/ignore corrupt lines
                    continue
        return events

    # -- serialization -------------------------------------------------------
    @staticmethod
    def _to_dict(event: ChatEvent) -> dict:
        return {
            "kind": event.kind.value,
            "text": event.text,
            "sender_nick": event.sender_nick,
            "sender_fpr": event.sender_fpr,
            "verified": event.verified,
            "ts": event.ts,
            "extra": event.extra,
        }

    @staticmethod
    def _from_dict(data: dict) -> ChatEvent:
        return ChatEvent(
            kind=EventKind(data["kind"]),
            text=data.get("text", ""),
            sender_nick=data.get("sender_nick", ""),
            sender_fpr=data.get("sender_fpr", ""),
            verified=data.get("verified", False),
            ts=data.get("ts", 0.0),
            extra=data.get("extra", {}) or {},
        )
