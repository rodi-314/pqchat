"""
pqchat.node — the decentralized mesh orchestrator (the heart of PQChat).

A `Node` owns:
  * the long-term `Identity` and the `KnownPeers` TOFU store,
  * a TCP `Listener` for inbound links and outbound `connect()` dials,
  * mDNS `Discovery` (advertise + browse) for zero-config LAN peers,
  * one `SecureSession` per connected peer (keyed by fingerprint),
  * a `FileTransferManager` and an optional `History`.

Behaviour:
  * On start: load history, bind the listener, advertise+browse mDNS, dial seed
    peers. Discovered peers in the same room are dialed automatically -> full mesh.
  * Connection de-duplication: if two peers dial each other simultaneously, the
    link whose initiator has the lexicographically smaller fingerprint is kept.
  * Each accepted/dialed link runs the handshake; on success the peer's
    fingerprint is checked against KnownPeers (TOFU): first contact is pinned and
    surfaced as a HANDSHAKE event; a changed fingerprint in strict mode tears the
    link down with a WARNING event.
  * `send_text` / `send_file` fan out to every live session (pairwise E2E).
  * Inbound records are decrypted per session and dispatched to events / file
    manager / roster. Everything the UI needs arrives via `events()`.

The Node exposes a clean async API to the UI/CLI and never blocks the event loop.
"""

from __future__ import annotations

import asyncio
import os
from typing import Dict, List, Optional

from . import config as _config
from . import handshake as _handshake
from . import transport as _transport
from .config import NodeConfig
from .events import ChatEvent, EventKind, PeerState, now_ms
from .filexfer import FileTransferManager
from .history import History
from .keystore import Identity, KnownPeers
from .protocol import AppKind, AppMessage, MsgType
from .session import SecureSession, SessionError
from .transport import Connection, Listener

try:  # discovery pulls in zeroconf; keep node importable without a live mesh.
    from .discovery import Discovery, PeerInfo
except Exception:  # pragma: no cover - optional dependency guard
    Discovery = None  # type: ignore[assignment]
    PeerInfo = None  # type: ignore[assignment]


class Node:
    def __init__(self, config: NodeConfig, identity: Identity, known_peers: KnownPeers):
        self.config = config
        self.identity = identity
        self.known_peers = known_peers
        self.suite = config.suite()
        self._sessions: Dict[str, SecureSession] = {}     # fingerprint -> session
        self._conns: Dict[str, Connection] = {}           # fingerprint -> connection
        self._reader_tasks: Dict[str, asyncio.Task] = {}  # fingerprint -> read loop
        # Bounded so a record-flooding peer cannot grow memory without limit.
        self._events: "asyncio.Queue[ChatEvent]" = asyncio.Queue(maxsize=20000)
        self._running = False

        self._listener: Optional[Listener] = None
        self._discovery = None
        self._history: Optional[History] = None
        self._file_mgr: Optional[FileTransferManager] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._bound_port: int = config.listen_port
        self._dial_tasks: "set[asyncio.Task]" = set()

    # --- lifecycle ----------------------------------------------------------
    async def start(self) -> None:
        """Bind the listener, start discovery, dial seed peers. Non-blocking."""
        self._running = True
        self._loop = asyncio.get_running_loop()

        self._history = History(
            self.config.room,
            persist=self.config.persist_history,
            identity_secret=self.identity.secret_key,
            log_dir=_config.history_dir(),
        )

        download_dir = _config.home_dir() / "downloads"
        try:
            download_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        self._file_mgr = FileTransferManager(download_dir, emit=self._emit)

        # Bind the TCP listener and capture the actually-bound port.
        self._listener = Listener(
            self.config.listen_host, self.config.listen_port, self._on_inbound
        )
        self._bound_port = await self._listener.start()

        # mDNS discovery (advertise + browse), if enabled and available.
        if (self.config.advertise_mdns or self.config.discover_mdns) and Discovery is not None:
            try:
                self._discovery = Discovery(
                    self.config.room,
                    on_peer=self._on_peer_threadsafe,
                    on_peer_gone=self._on_peer_gone_threadsafe,
                )
                if self.config.advertise_mdns:
                    self._discovery.advertise(
                        port=self._bound_port,
                        nickname=self.config.nickname,
                        fingerprint=self.identity.fingerprint,
                        suite_id=self.suite.id,
                        version="PQChat/1",
                    )
                if self.config.discover_mdns:
                    self._discovery.browse()
            except Exception as exc:  # noqa: BLE001 - never crash start()
                self._discovery = None
                self._emit(
                    ChatEvent(
                        kind=EventKind.SYSTEM,
                        text=f"mDNS discovery unavailable: {exc}",
                    )
                )

        # Dial configured seed peers.
        for seed in self.config.seed_peers:
            host, port = self._parse_seed(seed)
            if host is None:
                continue
            self._spawn_dial(host, port)

    async def stop(self) -> None:
        """Announce LEAVE to peers, close sessions, sockets and discovery."""
        self._running = False

        # Best-effort graceful LEAVE to every connected peer.
        leave = AppMessage(kind=int(AppKind.LEAVE), headers={}, body=b"")
        for fpr, session in list(self._sessions.items()):
            conn = self._conns.get(fpr)
            if conn is None:
                continue
            try:
                body = session.seal(leave)
                await conn.send_frame(MsgType.RECORD, body)
            except Exception:  # noqa: BLE001 - teardown is best-effort
                pass

        # Cancel per-session read loops.
        for task in list(self._reader_tasks.values()):
            task.cancel()
        for task in list(self._reader_tasks.values()):
            try:
                await task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
        self._reader_tasks.clear()

        # Cancel any in-flight dial tasks.
        for task in list(self._dial_tasks):
            task.cancel()
        self._dial_tasks.clear()

        # Close all connections.
        for conn in list(self._conns.values()):
            await conn.close()
        self._conns.clear()
        self._sessions.clear()

        # Stop discovery and the listener.
        if self._discovery is not None:
            try:
                self._discovery.close()
            except Exception:  # noqa: BLE001
                pass
            self._discovery = None
        if self._listener is not None:
            await self._listener.stop()
            self._listener = None

    # --- discovery callbacks (run on a zeroconf thread) ---------------------
    def _on_peer_threadsafe(self, peer_info) -> None:
        """Hop from the zeroconf thread back onto the asyncio loop."""
        loop = self._loop
        if loop is None:
            return
        loop.call_soon_threadsafe(self._maybe_dial, peer_info)

    def _on_peer_gone_threadsafe(self, instance_name: str) -> None:
        # Departure is detected authoritatively via session EOF / LEAVE; the
        # mDNS "gone" signal is advisory only, so nothing to do here.
        return

    def _maybe_dial(self, peer_info) -> None:
        """Decide whether to dial a freshly discovered peer (on the loop)."""
        if not self._running:
            return
        # Same-room/suite gating.
        if peer_info.suite_id and peer_info.suite_id != self.suite.id:
            self._emit(
                ChatEvent(
                    kind=EventKind.SYSTEM,
                    text=(
                        f"ignoring peer {peer_info.nickname or peer_info.addr}: "
                        f"suite {peer_info.suite_id!r} != {self.suite.id!r}"
                    ),
                )
            )
            return
        # Skip ourselves and peers we already have a session with.
        if peer_info.fingerprint:
            if peer_info.fingerprint == self.identity.fingerprint:
                return
            if peer_info.fingerprint in self._sessions:
                return
        if not peer_info.host or not peer_info.port:
            return
        self._spawn_dial(peer_info.host, peer_info.port)

    # --- dialing / accepting ------------------------------------------------
    def _spawn_dial(self, host: str, port: int) -> None:
        task = asyncio.ensure_future(self._dial(host, port))
        self._dial_tasks.add(task)
        task.add_done_callback(self._dial_tasks.discard)

    async def _dial(self, host: str, port: int) -> None:
        """Connect outbound, run the initiator handshake, register the session."""
        conn: Optional[Connection] = None
        try:
            conn = await _transport.connect(host, port)
            result = await _handshake.initiate(
                conn.reader,
                conn.writer,
                identity=self.identity,
                suite=self.suite,
                room=self.config.room,
                nickname=self.config.nickname,
                passphrase=self.config.passphrase,
            )
            await self._register_session(conn, result)
        except Exception as exc:  # noqa: BLE001 - never crash start()
            if conn is not None:
                await conn.close()
            if self._running:
                self._emit(
                    ChatEvent(
                        kind=EventKind.ERROR,
                        text=f"dial {host}:{port} failed: {exc}",
                    )
                )

    async def _on_inbound(self, conn: Connection) -> None:
        """Accept an inbound link, run the responder handshake, register it."""
        try:
            result = await _handshake.respond(
                conn.reader,
                conn.writer,
                identity=self.identity,
                suite=self.suite,
                room=self.config.room,
                nickname=self.config.nickname,
                passphrase=self.config.passphrase,
            )
            await self._register_session(conn, result)
        except Exception as exc:  # noqa: BLE001 - never crash the server loop
            await conn.close()
            if self._running:
                self._emit(
                    ChatEvent(
                        kind=EventKind.ERROR,
                        text=f"inbound handshake from {conn.peer_addr} failed: {exc}",
                    )
                )

    async def _register_session(
        self, conn: Connection, result: _handshake.HandshakeResult
    ) -> None:
        """TOFU-verify the peer, de-dup the link, and start its read loop."""
        peer_id = result.peer_identity
        fpr = peer_id.fingerprint

        # TOFU: pin on first contact, verify on subsequent contact.
        verified = False
        try:
            status = self.known_peers.verify_or_pin(
                peer_id, result.peer_nickname, strict=self.config.strict_tofu
            )
        except Exception as exc:  # noqa: BLE001 - e.g. FingerprintChangedError
            await conn.close()
            self._emit(
                ChatEvent(
                    kind=EventKind.WARNING,
                    text=f"refusing peer {result.peer_nickname}: {exc}",
                    sender_nick=result.peer_nickname,
                    sender_fpr=fpr,
                )
            )
            return

        # "verified" means a human compared the safety number out-of-band; being
        # pinned (TOFU) is not the same as being verified.
        verified = self.known_peers.is_verified(fpr)
        if status == "new":
            self._emit(
                ChatEvent(
                    kind=EventKind.HANDSHAKE,
                    text=(
                        f"first contact with {result.peer_nickname} "
                        f"(fingerprint {fpr})"
                    ),
                    sender_nick=result.peer_nickname,
                    sender_fpr=fpr,
                    verified=False,
                    extra={"fingerprint": fpr},
                )
            )
        elif status == "nick-reused":
            self._emit(
                ChatEvent(
                    kind=EventKind.WARNING,
                    text=(
                        f"{result.peer_nickname!r} presents a NEW identity {fpr}; "
                        "this nickname was previously seen with a different "
                        "fingerprint (possible impersonation)"
                    ),
                    sender_nick=result.peer_nickname,
                    sender_fpr=fpr,
                    verified=False,
                    extra={"fingerprint": fpr},
                )
            )

        # Connection de-duplication: if a session for this fingerprint already
        # exists, keep exactly one link deterministically across both ends.
        # Rule: keep the link whose INITIATOR fingerprint is lexicographically
        # smaller. The initiator fingerprint of a link is our own when we dialed,
        # or the peer's when we accepted.
        existing = self._sessions.get(fpr)
        if existing is not None:
            new_initiator = (
                self.identity.fingerprint if result.is_initiator else fpr
            )
            old_initiator = (
                self.identity.fingerprint
                if existing.result.is_initiator
                else fpr
            )
            keep_new = new_initiator < old_initiator
            if not keep_new:
                # Drop the new link, keep the existing one.
                await conn.close()
                return
            # Replace the existing link with the new one.
            await self._drop_session(fpr, announce_leave=False)

        self._sessions[fpr] = SecureSession(
            result,
            pad_block=self.config.pad_block if self.config.pad_messages else 0,
        )
        self._conns[fpr] = conn

        self._emit(
            ChatEvent(
                kind=EventKind.JOIN,
                text=f"{result.peer_nickname} joined",
                sender_nick=result.peer_nickname,
                sender_fpr=fpr,
                verified=verified,
                extra={"address": conn.peer_addr, "suite_id": result.suite.id},
            )
        )

        task = asyncio.ensure_future(
            self._reader_loop(fpr, conn, self._sessions[fpr])
        )
        self._reader_tasks[fpr] = task

    async def _reader_loop(
        self, fpr: str, conn: Connection, session: SecureSession
    ) -> None:
        """Decrypt inbound records for one peer and dispatch them."""
        nick = session.peer_nickname
        try:
            while True:
                mtype, body = await conn.recv_frame()
                if mtype != MsgType.RECORD:
                    # Ignore non-record frames post-handshake (e.g. ERROR).
                    continue
                try:
                    msg = session.open(body)
                except SessionError as exc:
                    # Authentication failure is a security event, not a clean EOF.
                    self._emit(
                        ChatEvent(
                            kind=EventKind.WARNING,
                            text=f"dropping {nick}: record authentication failed ({exc})",
                            sender_nick=nick,
                            sender_fpr=fpr,
                        )
                    )
                    break
                if not await self._dispatch(fpr, conn, session, nick, msg):
                    break  # graceful LEAVE
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - EOF or SessionError -> drop the peer
            pass
        finally:
            await self._drop_session(fpr, announce_leave=True, nick=nick)

    async def _dispatch(
        self,
        fpr: str,
        conn: Connection,
        session: SecureSession,
        nick: str,
        msg: AppMessage,
    ) -> bool:
        """Handle one decrypted AppMessage. Returns False to stop the loop."""
        verified = self.known_peers.is_verified(fpr)
        if msg.kind == int(AppKind.TEXT):
            self._emit(
                ChatEvent(
                    kind=EventKind.MESSAGE,
                    text=msg.body.decode("utf-8", "replace"),
                    sender_nick=nick,
                    sender_fpr=fpr,
                    verified=verified,
                )
            )
        elif msg.kind in (int(AppKind.FILE_OFFER), int(AppKind.FILE_CHUNK)):
            if self._file_mgr is not None:
                self._file_mgr.handle_incoming(fpr, nick, msg)
        elif msg.kind == int(AppKind.LEAVE):
            return False
        elif msg.kind == int(AppKind.PING):
            try:
                pong = AppMessage(kind=int(AppKind.PONG), headers={}, body=b"")
                await conn.send_frame(MsgType.RECORD, session.seal(pong))
            except Exception:  # noqa: BLE001
                return False
        # PONG / other kinds: ignored.
        return True

    async def _drop_session(
        self, fpr: str, *, announce_leave: bool, nick: str = ""
    ) -> None:
        """Tear down a peer's session/connection, emitting LEAVE once."""
        session = self._sessions.pop(fpr, None)
        if session is None:
            # Already dropped; still make sure no dangling conn remains.
            conn = self._conns.pop(fpr, None)
            if conn is not None:
                await conn.close()
            self._reader_tasks.pop(fpr, None)
            return

        conn = self._conns.pop(fpr, None)
        self._reader_tasks.pop(fpr, None)
        if conn is not None:
            await conn.close()

        if announce_leave:
            self._emit(
                ChatEvent(
                    kind=EventKind.LEAVE,
                    text=f"{nick or session.peer_nickname} left",
                    sender_nick=nick or session.peer_nickname,
                    sender_fpr=fpr,
                )
            )

    # --- outbound application actions ---------------------------------------
    async def send_text(self, text: str) -> None:
        """Encrypt + fan out a chat message to all connected peers."""
        msg = AppMessage.text(os.urandom(8).hex(), now_ms(), text)
        await self._fan_out(msg)

        # Local echo + history.
        self._emit(
            ChatEvent(
                kind=EventKind.MESSAGE,
                text=text,
                sender_nick=self.config.nickname,
                sender_fpr=self.identity.fingerprint,
                verified=True,
                extra={"self": True},
            )
        )

    async def send_file(self, path: str) -> None:
        """Offer and stream a file to all connected peers."""
        if self._file_mgr is None:
            raise RuntimeError("node not started")
        outgoing = self._file_mgr.make_offer(path)
        await self._fan_out(outgoing.offer)
        self._emit(
            ChatEvent(
                kind=EventKind.FILE_OFFER,
                text=f"offering {outgoing.name} ({outgoing.size} bytes)",
                sender_nick=self.config.nickname,
                sender_fpr=self.identity.fingerprint,
                extra={"file_id": outgoing.file_id, "name": outgoing.name,
                       "self": True},
            )
        )
        sent = 0
        for chunk in outgoing.chunks():
            await self._fan_out(chunk, drain=True)
            sent += 1
            self._emit(
                ChatEvent(
                    kind=EventKind.FILE_PROGRESS,
                    text=f"sending {outgoing.name}: chunk {sent}",
                    sender_nick=self.config.nickname,
                    sender_fpr=self.identity.fingerprint,
                    extra={"file_id": outgoing.file_id, "sent": sent,
                           "self": True},
                )
            )
        self._emit(
            ChatEvent(
                kind=EventKind.FILE_DONE,
                text=f"sent {outgoing.name} ({outgoing.size} bytes)",
                sender_nick=self.config.nickname,
                sender_fpr=self.identity.fingerprint,
                extra={"file_id": outgoing.file_id, "self": True},
            )
        )

    async def _fan_out(self, msg: AppMessage, *, drain: bool = False) -> None:
        """Seal `msg` per session and send to every live peer.

        A sealing/encoding error is message-shaped (it would fail identically for
        every peer), so it is reported once and aborts the send without dropping
        any session. Only a per-connection send failure drops that one peer.
        """
        for fpr in list(self._sessions.keys()):
            session = self._sessions.get(fpr)
            conn = self._conns.get(fpr)
            if session is None or conn is None:
                continue
            try:
                body = session.seal(msg)
            except Exception as exc:  # noqa: BLE001 - bad message, not a bad peer
                self._emit(
                    ChatEvent(
                        kind=EventKind.ERROR,
                        text=f"could not encrypt message: {exc}",
                    )
                )
                return
            try:
                await conn.send_frame(MsgType.RECORD, body)
            except Exception as exc:  # noqa: BLE001 - drop only this broken peer
                self._emit(
                    ChatEvent(
                        kind=EventKind.ERROR,
                        text=f"send to {session.peer_nickname} failed: {exc}",
                        sender_nick=session.peer_nickname,
                        sender_fpr=fpr,
                    )
                )
                await self._drop_session(fpr, announce_leave=True,
                                         nick=session.peer_nickname)

    # --- introspection for the UI -------------------------------------------
    def roster(self) -> List[PeerState]:
        """Current peers (including self), for the roster pane."""
        peers: List[PeerState] = [
            PeerState(
                fingerprint=self.identity.fingerprint,
                nickname=self.config.nickname,
                address=f"{self.config.listen_host}:{self._bound_port}",
                suite_id=self.suite.id,
                sig_alg=self.identity.sig_alg,
                verified=True,
                connected=True,
                is_self=True,
            )
        ]
        for fpr, session in self._sessions.items():
            conn = self._conns.get(fpr)
            peers.append(
                PeerState(
                    fingerprint=fpr,
                    nickname=session.peer_nickname,
                    address=conn.peer_addr if conn is not None else "",
                    suite_id=session.result.suite.id,
                    sig_alg=session.peer_identity.sig_alg,
                    verified=self.known_peers.is_verified(fpr),
                    connected=True,
                    is_self=False,
                )
            )
        return peers

    async def next_event(self) -> ChatEvent:
        """Await the next event (messages, joins, leaves, file progress, ...)."""
        return await self._events.get()

    # --- internals ----------------------------------------------------------
    def _emit(self, event: ChatEvent) -> None:
        """Record to history and enqueue for the UI."""
        if self._history is not None:
            try:
                self._history.append(event)
            except Exception:  # noqa: BLE001 - history is best-effort
                pass
        try:
            self._events.put_nowait(event)
        except asyncio.QueueFull:
            # Under flood, drop the oldest event to bound memory, then enqueue.
            try:
                self._events.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                self._events.put_nowait(event)
            except asyncio.QueueFull:
                pass

    @staticmethod
    def _parse_seed(seed: str) -> tuple[Optional[str], int]:
        """Parse a "host:port" seed string. Returns (None, 0) on failure."""
        seed = seed.strip()
        if not seed or ":" not in seed:
            return None, 0
        host, _, port_s = seed.rpartition(":")
        try:
            return host, int(port_s)
        except ValueError:
            return None, 0

    @property
    def listen_port(self) -> int:
        return self._bound_port

    @property
    def fingerprint(self) -> str:
        return self.identity.fingerprint
