"""
pqchat.filexfer — chunked, integrity-checked file transfer over sessions.

Files travel as ordinary encrypted application messages, so transfers inherit the
channel's confidentiality and authenticity. A transfer is:

    FILE_OFFER  headers={file_id, name, size, chunks, sha256, ts}
    FILE_CHUNK  headers={file_id, index}            body = raw chunk bytes
    FILE_DONE/ACK ...

The `FileTransferManager` turns a path into an offer plus a stream of chunk
`AppMessage`s for the Node to fan out, and reassembles inbound chunks to disk,
verifying the SHA-256 before exposing the completed file. The Node owns the
actual record sending; this module owns chunking, reassembly and integrity.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable, Dict, Iterator, Optional

from . import crypto
from .events import ChatEvent, EventKind
from .protocol import AppKind, AppMessage

CHUNK_SIZE = 64 * 1024
# Hard cap on an auto-accepted inbound file (disk/RAM exhaustion guard). A peer
# cannot make us write more than this regardless of its declared size.
MAX_FILE_SIZE = 2 * 1024 * 1024 * 1024  # 2 GiB
# file_id is generated as os.urandom(8).hex() on the send side; accept only that
# shape so it is safe to embed in the ".<file_id>.part" temp filename.
_FILE_ID_RE = re.compile(r"[0-9a-fA-F]{1,32}\Z")


def _sanitize_name(raw: str, fallback: str) -> str:
    """Reduce a peer-supplied file name to a safe bare filename within downloads.

    Strips any directory component and rejects traversal / absolute / separator /
    NUL tricks, falling back to `fallback` (the file_id) when nothing safe remains.
    """
    safe = os.path.basename(raw or "")
    if (not safe or safe in (".", "..") or "/" in safe or "\\" in safe
            or "\x00" in safe):
        return fallback
    return safe


@dataclass
class IncomingTransfer:
    file_id: str
    name: str
    size: int
    total_chunks: int
    sha256: str
    sender_fpr: str
    received_chunks: int = 0
    bytes_written: int = 0
    path: Optional[Path] = None
    done: bool = False
    _fh: Optional[BinaryIO] = field(default=None, repr=False)


class FileTransferManager:
    def __init__(self, download_dir: Path, emit: Callable[[ChatEvent], None]):
        self.download_dir = Path(download_dir)
        self.emit = emit
        self._incoming: Dict[str, IncomingTransfer] = {}

    def make_offer(self, path: Path) -> "OutgoingTransfer":
        """Prepare an outbound transfer: compute id/size/sha256 and a chunk plan."""
        path = Path(path)
        data = path.read_bytes()
        size = len(data)
        digest = crypto.sha256(data).hex()
        total_chunks = (size + CHUNK_SIZE - 1) // CHUNK_SIZE  # ceil
        file_id = os.urandom(8).hex()
        name = path.name
        offer = AppMessage(
            kind=int(AppKind.FILE_OFFER),
            headers={
                "file_id": file_id,
                "name": name,
                "size": str(size),
                "chunks": str(total_chunks),
                "sha256": digest,
                "ts": str(int(time.time())),
            },
            body=b"",
        )
        return OutgoingTransfer(
            file_id=file_id,
            name=name,
            size=size,
            sha256=digest,
            offer=offer,
            _path=path,
        )

    def handle_incoming(self, sender_fpr: str, sender_nick: str, msg: AppMessage) -> None:
        """Process an inbound FILE_* AppMessage, reassembling and verifying."""
        if msg.kind == int(AppKind.FILE_OFFER):
            self._handle_offer(sender_fpr, sender_nick, msg)
        elif msg.kind == int(AppKind.FILE_CHUNK):
            self._handle_chunk(sender_fpr, sender_nick, msg)
        # other kinds ignored here

    # -- internals -----------------------------------------------------------
    def _handle_offer(self, sender_fpr: str, sender_nick: str, msg: AppMessage) -> None:
        h = msg.headers
        file_id = h.get("file_id", "")
        # Reject anything but a well-formed hex id: it is interpolated into the
        # temp file name, so a hostile id could otherwise escape download_dir.
        if not file_id or not _FILE_ID_RE.match(file_id) or file_id in self._incoming:
            return
        try:
            size = int(h.get("size", "0"))
            total_chunks = int(h.get("chunks", "0"))
        except ValueError:
            return
        # Bound declared size and chunk count to refuse disk/RAM-exhausting offers.
        max_chunks = MAX_FILE_SIZE // CHUNK_SIZE + 1
        if size < 0 or size > MAX_FILE_SIZE or total_chunks < 0 or total_chunks > max_chunks:
            self.emit(ChatEvent(
                kind=EventKind.ERROR,
                text=f"{sender_nick} offered an oversized/invalid file; rejected",
                sender_nick=sender_nick, sender_fpr=sender_fpr,
            ))
            return
        # Strip any directory component from the peer-supplied name.
        name = _sanitize_name(h.get("name", ""), file_id)
        digest = h.get("sha256", "")

        self.download_dir.mkdir(parents=True, exist_ok=True)
        tmp_path = self.download_dir / f".{file_id}.part"
        fh = open(tmp_path, "wb")

        t = IncomingTransfer(
            file_id=file_id,
            name=name,
            size=size,
            total_chunks=total_chunks,
            sha256=digest,
            sender_fpr=sender_fpr,
            path=tmp_path,
            _fh=fh,
        )
        self._incoming[file_id] = t
        self.emit(
            ChatEvent(
                kind=EventKind.FILE_OFFER,
                text=f"{sender_nick} offers file {name} ({size} bytes)",
                sender_nick=sender_nick,
                sender_fpr=sender_fpr,
                extra={"file_id": file_id, "name": name, "size": size},
            )
        )

    def _handle_chunk(self, sender_fpr: str, sender_nick: str, msg: AppMessage) -> None:
        h = msg.headers
        file_id = h.get("file_id", "")
        t = self._incoming.get(file_id)
        if t is None or t.done:
            return  # unknown / completed transfer
        try:
            index = int(h.get("index", "-1"))
        except ValueError:
            return
        # chunks arrive in order over TCP; tolerate the expected index only
        if index != t.received_chunks:
            return
        if t._fh is None:
            return
        # Never write more than the peer declared, nor beyond the global cap.
        limit = min(t.size if t.size > 0 else 0, MAX_FILE_SIZE)
        if t.bytes_written + len(msg.body) > limit:
            self._abort(sender_fpr, sender_nick, t, "exceeded its declared size")
            return
        t._fh.write(msg.body)
        t.bytes_written += len(msg.body)
        t.received_chunks += 1

        if t.received_chunks >= t.total_chunks:
            self._finish(sender_fpr, sender_nick, t)
        elif t.total_chunks and (t.received_chunks % 4 == 0):
            self.emit(
                ChatEvent(
                    kind=EventKind.FILE_PROGRESS,
                    text=f"receiving {t.name}: {t.received_chunks}/{t.total_chunks}",
                    sender_nick=sender_nick,
                    sender_fpr=sender_fpr,
                    extra={
                        "file_id": t.file_id,
                        "received": t.received_chunks,
                        "total": t.total_chunks,
                    },
                )
            )

    def _abort(self, sender_fpr: str, sender_nick: str,
               t: IncomingTransfer, reason: str) -> None:
        """Tear down a misbehaving inbound transfer and discard its partial file."""
        if t._fh is not None:
            try:
                t._fh.close()
            except OSError:
                pass
            t._fh = None
        if t.path is not None:
            try:
                t.path.unlink()
            except OSError:
                pass
        t.done = True
        self.emit(ChatEvent(
            kind=EventKind.ERROR,
            text=f"file {t.name} aborted: {reason}",
            sender_nick=sender_nick, sender_fpr=sender_fpr,
            extra={"file_id": t.file_id},
        ))

    def _finish(self, sender_fpr: str, sender_nick: str, t: IncomingTransfer) -> None:
        assert t._fh is not None and t.path is not None
        t._fh.flush()
        t._fh.close()
        t._fh = None

        data = t.path.read_bytes()
        actual = crypto.sha256(data).hex()
        if not crypto.constant_time_eq(
            actual.encode("ascii"), t.sha256.encode("ascii")
        ):
            # integrity failure: discard
            try:
                t.path.unlink()
            except OSError:
                pass
            t.done = True
            self.emit(
                ChatEvent(
                    kind=EventKind.ERROR,
                    text=f"file {t.name} failed integrity check; discarded",
                    sender_nick=sender_nick,
                    sender_fpr=sender_fpr,
                    extra={"file_id": t.file_id},
                )
            )
            return

        final = self._unique_path(t.name)
        # Defense-in-depth: the resolved destination must stay inside download_dir,
        # and a failed rename must not orphan the temp file or crash the loop.
        try:
            if final.resolve().parent != self.download_dir.resolve():
                raise OSError("destination escapes the download directory")
            t.path.rename(final)
        except OSError as exc:
            try:
                t.path.unlink()
            except OSError:
                pass
            t.done = True
            self.emit(
                ChatEvent(
                    kind=EventKind.ERROR,
                    text=f"could not save {t.name}: {exc}",
                    sender_nick=sender_nick,
                    sender_fpr=sender_fpr,
                    extra={"file_id": t.file_id},
                )
            )
            return
        t.path = final
        t.done = True
        self.emit(
            ChatEvent(
                kind=EventKind.FILE_DONE,
                text=f"received {final.name} ({t.size} bytes)",
                sender_nick=sender_nick,
                sender_fpr=sender_fpr,
                extra={"file_id": t.file_id, "path": str(final)},
            )
        )

    def _unique_path(self, name: str) -> Path:
        base = self.download_dir / name
        if not base.exists():
            return base
        stem = base.stem
        suffix = base.suffix
        i = 1
        while True:
            cand = self.download_dir / f"{stem} ({i}){suffix}"
            if not cand.exists():
                return cand
            i += 1


@dataclass
class OutgoingTransfer:
    file_id: str
    name: str
    size: int
    sha256: str
    offer: AppMessage
    _path: Path

    def chunks(self) -> Iterator[AppMessage]:
        """Yield FILE_CHUNK AppMessages in order."""
        with open(self._path, "rb") as f:
            index = 0
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                yield AppMessage(
                    kind=int(AppKind.FILE_CHUNK),
                    headers={"file_id": self.file_id, "index": str(index)},
                    body=chunk,
                )
                index += 1
