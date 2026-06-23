"""
pqchat.discovery — LAN peer discovery via mDNS / zeroconf.

A node both *advertises* its own service and *browses* for others sharing the
same room, under the service type ``_pqchat._tcp.local.``. TXT-record properties
carry everything a peer needs to decide whether to dial and how to handshake:

    room      room name
    nick      advertised nickname
    fpr       identity fingerprint (for display; verified during handshake)
    suite     cipher-suite id (peers must match)
    ver       protocol version

Zeroconf callbacks may fire on a background thread; `on_peer` / `on_peer_gone`
MUST therefore be thread-safe. The Node wraps them with
`loop.call_soon_threadsafe` to hop back onto the asyncio loop.

mDNS only spans a single broadcast domain; cross-subnet peers are added manually
via seed peers in `node`/`cli`.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from zeroconf import (
    NonUniqueNameException,
    ServiceBrowser,
    ServiceInfo,
    ServiceStateChange,
    Zeroconf,
)

from .config import SERVICE_TYPE


def _local_ip() -> str:
    """Best-effort primary LAN IPv4 address; falls back to loopback."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # No packets are sent for a UDP connect; this just picks the route's
        # source address toward an off-link destination.
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


@dataclass
class PeerInfo:
    instance: str          # unique mDNS instance name
    host: str
    port: int
    room: str = ""
    nickname: str = ""
    fingerprint: str = ""
    suite_id: str = ""
    version: str = ""
    addresses: List[str] = field(default_factory=list)

    @property
    def addr(self) -> str:
        return f"{self.host}:{self.port}"


class Discovery:
    """Advertise this node and browse for room peers.

    `on_peer(PeerInfo)` is called when a matching peer appears or updates;
    `on_peer_gone(instance_name)` when one disappears.
    """

    def __init__(
        self,
        room: str,
        *,
        on_peer: Callable[[PeerInfo], None],
        on_peer_gone: Optional[Callable[[str], None]] = None,
    ):
        self.room = room
        self.on_peer = on_peer
        self.on_peer_gone = on_peer_gone
        self._zc = Zeroconf()
        self._info: Optional[ServiceInfo] = None
        self._browser: Optional[ServiceBrowser] = None
        self._own_name: Optional[str] = None

    def advertise(
        self,
        *,
        port: int,
        nickname: str,
        fingerprint: str,
        suite_id: str,
        version: str,
    ) -> None:
        """Register this node's service. Call before/after `browse` as needed."""
        name = f"{nickname}-{fingerprint[:9]}.{SERVICE_TYPE}"
        self._own_name = name
        try:
            local_ip = _local_ip()
            addr = socket.inet_aton(local_ip)
        except OSError:
            addr = socket.inet_aton("127.0.0.1")
        properties = {
            b"room": self.room.encode("utf-8"),
            b"nick": nickname.encode("utf-8"),
            b"fpr": fingerprint.encode("utf-8"),
            b"suite": suite_id.encode("utf-8"),
            b"ver": version.encode("utf-8"),
        }
        self._info = ServiceInfo(
            SERVICE_TYPE,
            name,
            addresses=[addr],
            port=port,
            properties=properties,
        )
        try:
            self._zc.register_service(self._info)
        except NonUniqueNameException:
            # Already advertising under this name; nothing more to do.
            pass

    def browse(self) -> None:
        """Start browsing for peers in the same room."""
        self._browser = ServiceBrowser(
            self._zc, SERVICE_TYPE, handlers=[self._on_state_change]
        )

    def _on_state_change(
        self,
        zeroconf: Zeroconf,  # keyword name fixed by the library
        service_type: str,
        name: str,
        state_change: ServiceStateChange,
    ) -> None:
        """Zeroconf callback (runs on a background thread).

        On add/update we resolve and surface matching room peers; on remove we
        report the departed instance. The callbacks provided by the Node are
        responsible for hopping back onto the asyncio loop.
        """
        if state_change is ServiceStateChange.Removed:
            if self.on_peer_gone is not None:
                self.on_peer_gone(name)
            return

        # Added / Updated: skip our own advertisement.
        if name == self._own_name:
            return

        try:
            info = zeroconf.get_service_info(service_type, name)
        except Exception:
            info = None
        if info is None:
            return

        peer = self._parse(name, info)
        if peer is None or peer.room != self.room:
            return
        self.on_peer(peer)

    def _parse(self, name: str, info: ServiceInfo) -> Optional[PeerInfo]:
        """Turn a resolved ServiceInfo into a PeerInfo (best effort)."""
        try:
            addresses = list(info.parsed_addresses())
        except Exception:
            addresses = []
        host = addresses[0] if addresses else ""
        if not host:
            return None

        def _prop(key: str) -> str:
            raw = (info.properties or {}).get(key.encode("utf-8"))
            if raw is None:
                return ""
            if isinstance(raw, bytes):
                try:
                    return raw.decode("utf-8")
                except UnicodeDecodeError:
                    return ""
            return str(raw)

        return PeerInfo(
            instance=name,
            host=host,
            port=int(info.port or 0),
            room=_prop("room"),
            nickname=_prop("nick"),
            fingerprint=_prop("fpr"),
            suite_id=_prop("suite"),
            version=_prop("ver"),
            addresses=addresses,
        )

    def close(self) -> None:
        """Unregister services and stop browsing."""
        try:
            self._zc.unregister_all_services()
        except Exception:
            pass
        try:
            self._zc.close()
        except Exception:
            pass
