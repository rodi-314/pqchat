"""
pqchat.config — paths, defaults and the runtime configuration object.

All on-disk state lives under ``$PQCHAT_HOME`` (default ``~/.pqchat``):

    identity.key      encrypted long-term signature keypair (see keystore.py)
    identity.pub      public identity material (algorithm + public key)
    known_peers.json  TOFU store of pinned peer fingerprints
    config.json       persisted user defaults (nickname, suite, ...)
    history/          optional encrypted transcripts, one file per room

This module performs no crypto; it only resolves locations and validates the
selected cipher suite via `pqchat.crypto`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import crypto

APP_NAME = "pqchat"
SERVICE_TYPE = "_pqchat._tcp.local."   # mDNS / zeroconf service type
DEFAULT_PORT = 49555                   # default TCP listen port (0 = ephemeral)


def home_dir() -> Path:
    """Base directory for all PQChat state (override with $PQCHAT_HOME)."""
    env = os.environ.get("PQCHAT_HOME")
    base = Path(env) if env else Path.home() / f".{APP_NAME}"
    return base


def ensure_home() -> Path:
    d = home_dir()
    d.mkdir(parents=True, exist_ok=True)
    (d / "history").mkdir(exist_ok=True)
    # Best-effort tighten permissions on POSIX (private keys live here).
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def identity_key_path() -> Path:
    return home_dir() / "identity.key"


def identity_pub_path() -> Path:
    return home_dir() / "identity.pub"


def known_peers_path() -> Path:
    return home_dir() / "known_peers.json"


def config_path() -> Path:
    return home_dir() / "config.json"


def history_dir() -> Path:
    return home_dir() / "history"


@dataclass
class NodeConfig:
    """Everything a running node needs. Built by the CLI from flags + config.json."""

    nickname: str = "anon"
    room: str = "lobby"

    # Cipher suite selection (names resolved through pqchat.crypto).
    kem: str = crypto.DEFAULT_KEM
    sig: str = crypto.DEFAULT_SIG
    aead: str = crypto.DEFAULT_AEAD

    # Networking.
    listen_host: str = "0.0.0.0"
    listen_port: int = DEFAULT_PORT
    advertise_mdns: bool = True
    discover_mdns: bool = True
    seed_peers: list[str] = field(default_factory=list)  # "host:port" manual peers

    # Security / trust.
    passphrase: Optional[str] = None       # room PSK; None -> no PSK gating
    strict_tofu: bool = True               # refuse on fingerprint change
    pad_messages: bool = True              # pad records to blunt size analysis
    pad_block: int = 256                   # padding granularity in bytes

    # Storage / UX.
    persist_history: bool = False          # save encrypted transcript to disk
    simple_ui: bool = False                # line-based UI instead of the TUI

    def suite(self) -> "crypto.CipherSuite":
        """Resolve and validate the configured cipher suite."""
        return crypto.CipherSuite.from_names(self.kem, self.sig, self.aead)
