"""
pqchat.events — shared, dependency-light value types.

These types cross module boundaries (node -> ui, history, filexfer) and live in
a leaf module to keep the import graph acyclic. They carry no behaviour.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class EventKind(str, Enum):
    MESSAGE = "message"        # a chat message from a peer (or echo of self)
    SYSTEM = "system"          # informational notice
    JOIN = "join"              # a peer completed handshake and joined
    LEAVE = "leave"            # a peer departed / disconnected
    HANDSHAKE = "handshake"    # first-contact fingerprint notice (TOFU)
    WARNING = "warning"        # security warning (e.g. fingerprint changed)
    ERROR = "error"            # error notice
    FILE_OFFER = "file_offer"  # an incoming file is offered
    FILE_PROGRESS = "file_progress"
    FILE_DONE = "file_done"


@dataclass
class ChatEvent:
    """A single thing that happened, for display by the UI and the history log."""

    kind: EventKind
    text: str = ""
    sender_nick: str = ""
    sender_fpr: str = ""                 # peer identity fingerprint, if any
    verified: bool = False               # peer fingerprint is pinned/known
    ts: float = field(default_factory=time.time)
    extra: dict = field(default_factory=dict)  # kind-specific metadata


@dataclass
class PeerState:
    """A connected peer as seen by the roster."""

    fingerprint: str
    nickname: str
    address: str = ""                    # "host:port"
    suite_id: str = ""
    sig_alg: str = ""
    verified: bool = False               # pinned in known_peers
    connected: bool = True
    is_self: bool = False


def now_ms() -> int:
    return int(time.time() * 1000)
