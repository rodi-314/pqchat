"""
Regression tests for the security-review findings. Each test fails against the
pre-fix code and passes after the fix.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from pqchat import crypto
from pqchat import keystore as KS
from pqchat.filexfer import FileTransferManager, MAX_FILE_SIZE
from pqchat.handshake import HandshakeResult
from pqchat.keystore import PublicIdentity
from pqchat.protocol import AppKind, AppMessage
from pqchat.session import SecureSession


def _session_pair(pad_block=256):
    """Two complementary SecureSessions sharing keys (no real handshake needed)."""
    suite = crypto.CipherSuite.from_names()
    sk, rk = os.urandom(32), os.urandom(32)
    snb, rnb = os.urandom(12), os.urandom(12)
    th = os.urandom(32)
    pid = PublicIdentity("slhdsa128f", b"\x00" * 32)
    ri = HandshakeResult(pid, "bob", suite, sk, rk, snb, rnb, th, True)
    rr = HandshakeResult(pid, "alice", suite, rk, sk, rnb, snb, th, False)
    return SecureSession(ri, pad_block=pad_block), SecureSession(rr, pad_block=pad_block)


# HIGH #1 — padding length prefix must handle records far larger than 64 KiB.
@pytest.mark.parametrize("body_size", [64 * 1024, 256 * 1024, 1024 * 1024])
def test_large_record_padding_roundtrip(body_size):
    si, sr = _session_pair(pad_block=256)
    big = AppMessage(int(AppKind.FILE_CHUNK),
                     {"file_id": "abc", "index": "0"}, os.urandom(body_size))
    body = si.seal(big)               # must not raise OverflowError
    got = sr.open(body)
    assert got.body == big.body and got.kind == int(AppKind.FILE_CHUNK)


# HIGH #2/#3 — a malicious file name must never escape the download directory.
def test_file_offer_path_traversal_is_contained(tmp_path):
    dl = tmp_path / "dl"; dl.mkdir()
    sentinel = tmp_path / "ESCAPED_pqchat_evil"
    assert not sentinel.exists()
    mgr = FileTransferManager(dl, emit=lambda e: None)
    payload = b"malicious"
    offer = AppMessage(int(AppKind.FILE_OFFER), {
        "file_id": "deadbeef",
        "name": f"../../{sentinel.name}",     # traversal attempt
        "size": str(len(payload)),
        "chunks": "1",
        "sha256": crypto.sha256(payload).hex(),
    }, b"")
    mgr.handle_incoming("fpr", "mallory", offer)
    mgr.handle_incoming("fpr", "mallory",
                        AppMessage(int(AppKind.FILE_CHUNK),
                                   {"file_id": "deadbeef", "index": "0"}, payload))
    # Nothing was written outside the download dir...
    assert not sentinel.exists()
    # ...and the file landed inside dl under a sanitized basename.
    saved = [p for p in dl.iterdir() if not p.name.startswith(".")]
    assert saved and all(p.parent == dl for p in saved)
    assert saved[0].read_bytes() == payload


# HIGH #3 — a file_id containing path characters is rejected outright.
def test_file_offer_bad_file_id_rejected(tmp_path):
    dl = tmp_path / "dl"; dl.mkdir()
    mgr = FileTransferManager(dl, emit=lambda e: None)
    offer = AppMessage(int(AppKind.FILE_OFFER), {
        "file_id": "../../etc/x", "name": "a.bin", "size": "4",
        "chunks": "1", "sha256": crypto.sha256(b"data").hex(),
    }, b"")
    mgr.handle_incoming("fpr", "mallory", offer)
    assert list(dl.iterdir()) == []  # no .part file created


# MEDIUM #5 — an over-large declared size is refused before writing.
def test_oversized_file_offer_rejected(tmp_path):
    dl = tmp_path / "dl"; dl.mkdir()
    events = []
    mgr = FileTransferManager(dl, emit=events.append)
    offer = AppMessage(int(AppKind.FILE_OFFER), {
        "file_id": "cafef00d", "name": "huge.bin",
        "size": str(MAX_FILE_SIZE + 1), "chunks": "1", "sha256": "00",
    }, b"")
    mgr.handle_incoming("fpr", "mallory", offer)
    assert list(dl.iterdir()) == []
    assert any("oversized" in e.text or "rejected" in e.text for e in events)


# MEDIUM #4 — identity key file is created 0600.
def test_identity_key_is_0600(tmp_path):
    ident = KS.generate_identity("mldsa44")
    kp, pp = tmp_path / "id.key", tmp_path / "id.pub"
    KS.save_identity(ident, kp, pp, passphrase="pw")
    assert stat.S_IMODE(kp.stat().st_mode) == 0o600


# MEDIUM #6/#7/#8 — pinned != verified; nick reuse is detected; strict raises.
def test_tofu_pinned_vs_verified_and_nick_reuse(tmp_path):
    store = KS.KnownPeers(tmp_path / "known.json")
    a = KS.generate_identity("mldsa44").public()
    assert store.verify_or_pin(a, "alice", strict=True) == "new"
    assert store.is_verified(a.fingerprint) is False      # pinned is not verified
    assert store.mark_verified(a.fingerprint) is True
    assert store.is_verified(a.fingerprint) is True
    # mark_verified survives reload and is not clobbered by re-pin
    store.pin(a, "alice")
    assert store.is_verified(a.fingerprint) is True
    assert KS.KnownPeers(tmp_path / "known.json").is_verified(a.fingerprint) is True

    # A different identity claiming the same nickname is flagged / refused.
    b = KS.generate_identity("mldsa44").public()
    with pytest.raises(KS.FingerprintChangedError):
        store.verify_or_pin(b, "alice", strict=True)
    assert store.verify_or_pin(b, "alice", strict=False) == "nick-reused"


# HIGH #1 integration — a real >64 KiB file transfer over the live mesh must
# succeed AND must not tear down the sender's peer sessions (the old cascade).
def test_two_node_file_transfer_keeps_mesh(tmp_path, monkeypatch):
    import asyncio
    from pqchat.config import NodeConfig
    from pqchat.events import EventKind
    from pqchat.node import Node

    monkeypatch.setenv("PQCHAT_HOME", str(tmp_path / "home"))

    async def run():
        def mk(nick):
            ident = KS.generate_identity("slhdsa128f")
            kp = KS.KnownPeers(tmp_path / f"{nick}.json")
            cfg = NodeConfig(nickname=nick, room="dev", listen_host="127.0.0.1",
                             listen_port=0, advertise_mdns=False, discover_mdns=False)
            return Node(cfg, ident, kp), cfg

        a, _ = mk("alice"); await a.start()
        b, bcfg = mk("bob"); bcfg.seed_peers = [f"127.0.0.1:{a.listen_port}"]
        await b.start()
        await asyncio.sleep(0.3)

        src = tmp_path / "payload.bin"
        src.write_bytes(os.urandom(200_000))           # ~4 chunks, well over 64 KiB
        await a.send_file(str(src))

        dst = None
        for _ in range(500):
            ev = await asyncio.wait_for(b.next_event(), timeout=20)
            if ev.kind == EventKind.FILE_DONE and ev.extra.get("path"):
                dst = Path(ev.extra["path"]); break
        assert dst is not None and dst.read_bytes() == src.read_bytes()
        # mesh survived the transfer (no cascade teardown)
        assert [p.nickname for p in a.roster() if not p.is_self] == ["bob"]
        await a.stop(); await b.stop()

    asyncio.run(run())
