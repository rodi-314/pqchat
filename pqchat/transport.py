"""
pqchat.transport — asyncio TCP transport with framed read/write.

Thin wrapper over `asyncio` streams that speaks the `protocol` framing. The
`Node` uses `connect()` to dial discovered/seed peers and a `Listener` to accept
inbound links; each yields a `Connection` that the handshake and session layers
drive.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional, Tuple

from . import protocol


@dataclass
class Connection:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    peer_host: str
    peer_port: int

    @property
    def peer_addr(self) -> str:
        return f"{self.peer_host}:{self.peer_port}"

    async def send_frame(self, msg_type: int, body: bytes) -> None:
        """Frame and write one message, flushing the stream."""
        self.writer.write(protocol.encode_frame(msg_type, body))
        await self.writer.drain()

    async def recv_frame(self) -> Tuple[int, bytes]:
        """Read exactly one frame -> (msg_type, body)."""
        return await protocol.read_frame(self.reader)

    async def close(self) -> None:
        """Close the underlying stream, swallowing teardown errors."""
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except (OSError, asyncio.CancelledError):
            pass


def _peername(writer: asyncio.StreamWriter, host: str, port: int) -> Tuple[str, int]:
    """Resolve the remote (host, port) from the socket, falling back to args."""
    try:
        peer = writer.get_extra_info("peername")
        if peer:
            return str(peer[0]), int(peer[1])
    except (OSError, IndexError, TypeError, ValueError):
        pass
    return host, port


async def connect(host: str, port: int, timeout: float = 10.0) -> Connection:
    """Dial a peer and return a Connection. Raises OSError/asyncio.TimeoutError."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout
    )
    peer_host, peer_port = _peername(writer, host, port)
    return Connection(reader, writer, peer_host, peer_port)


class Listener:
    """Accepts inbound TCP connections, invoking `on_connection` per peer."""

    def __init__(
        self,
        host: str,
        port: int,
        on_connection: Callable[[Connection], Awaitable[None]],
    ):
        self.host = host
        self.port = port
        self.on_connection = on_connection
        self._server: Optional[asyncio.AbstractServer] = None

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Wrap an accepted stream and dispatch to on_connection.

        Any exception is contained here and the connection is closed, so a
        single misbehaving peer can never tear down the server loop.
        """
        host, port = _peername(writer, self.host, self.port)
        conn = Connection(reader, writer, host, port)
        try:
            await self.on_connection(conn)
        except Exception:
            await conn.close()

    async def start(self) -> int:
        """Bind and start serving. Returns the actually-bound port."""
        self._server = await asyncio.start_server(
            self._handle, self.host, self.port
        )
        return self.bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except (OSError, asyncio.CancelledError):
                pass
            self._server = None

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self.port
        return self._server.sockets[0].getsockname()[1]
