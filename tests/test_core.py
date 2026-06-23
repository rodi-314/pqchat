"""
Acceptance oracle for PQChat. These tests exercise the *public contract* of each
layer (not internals), across multiple PQC cipher suites, and define "done" for
the implementation. They use real loopback sockets and in-process nodes.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
from pathlib import Path

import pytest

from pqchat import crypto
from pqchat.protocol import AppMessage, AppKind, MsgType, encode_frame, read_frame

# Suites covering every algorithm family the user asked for.
SUITES = [
    crypto.CipherSuite.from_names("mlkem768", "slhdsa128f", "chacha20poly1305"),  # defaults
    crypto.CipherSuite.from_names("x25519mlkem768", "mldsa65", "aes256gcm"),      # hybrid + ML-DSA
    crypto.CipherSuite.from_names("mlkem512", "mldsa44", "chacha20poly1305"),
]
SUITE_IDS = [s.id for s in SUITES]


# --------------------------------------------------------------------------- #
# keystore: identity persistence (encrypted at rest) + TOFU
# --------------------------------------------------------------------------- #
def test_identity_roundtrip_encrypted(tmp_path):
    from pqchat import keystore as KS

    ident = KS.generate_identity("slhdsa128f")
    kp, pp = tmp_path / "id.key", tmp_path / "id.pub"
    KS.save_identity(ident, kp, pp, passphrase="correct horse")
    loaded = KS.load_identity(kp, passphrase="correct horse")
    assert loaded.public_key == ident.public_key
    assert loaded.secret_key == ident.secret_key
    assert loaded.fingerprint == ident.fingerprint
    # public file readable without the passphrase
    assert KS.load_public_identity(pp).fingerprint == ident.fingerprint
    # wrong passphrase is rejected, not silently wrong
    with pytest.raises(KS.BadPassphraseError):
        KS.load_identity(kp, passphrase="wrong")
    # encrypted-at-rest: raw secret key bytes must not appear in the file
    assert ident.secret_key not in kp.read_bytes()


def test_known_peers_tofu(tmp_path):
    from pqchat import keystore as KS

    store = KS.KnownPeers(tmp_path / "known.json")
    a = KS.generate_identity("mldsa44").public()
    assert store.verify_or_pin(a, "alice", strict=True) == "new"
    assert store.is_known(a.fingerprint)
    assert store.verify_or_pin(a, "alice", strict=True) == "known"
    # survives reload
    store2 = KS.KnownPeers(tmp_path / "known.json")
    assert store2.is_known(a.fingerprint)


# --------------------------------------------------------------------------- #
# handshake + session: mutual auth, key agreement, AEAD, tamper detection
# --------------------------------------------------------------------------- #
async def _run_handshake(suite, *, psk_i=None, psk_r=None):
    from pqchat import keystore as KS, handshake as HS

    id_i = KS.generate_identity(suite.sig_name)
    id_r = KS.generate_identity(suite.sig_name)
    results = {}

    async def server(reader, writer):
        results["r"] = await HS.respond(
            reader, writer, identity=id_r, suite=suite,
            room="dev", nickname="bob", passphrase=psk_r)
        writer.close()

    srv = await asyncio.start_server(server, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    results["i"] = await HS.initiate(
        reader, writer, identity=id_i, suite=suite,
        room="dev", nickname="alice", passphrase=psk_i)
    # let the server task finish
    await asyncio.sleep(0.05)
    writer.close()
    srv.close()
    await srv.wait_closed()
    return id_i, id_r, results["i"], results["r"]


@pytest.mark.parametrize("suite", SUITES, ids=SUITE_IDS)
def test_handshake_agrees_and_authenticates(suite):
    id_i, id_r, ri, rr = asyncio.run(_run_handshake(suite))
    # complementary directional keys
    assert ri.send_key == rr.recv_key and ri.recv_key == rr.send_key
    assert ri.send_nonce_base == rr.recv_nonce_base
    assert ri.transcript_hash == rr.transcript_hash
    assert ri.is_initiator and not rr.is_initiator
    # each side learned the other's true identity (defeats MITM)
    assert ri.peer_identity.fingerprint == id_r.fingerprint
    assert rr.peer_identity.fingerprint == id_i.fingerprint
    assert ri.peer_nickname == "bob" and rr.peer_nickname == "alice"


@pytest.mark.parametrize("suite", SUITES, ids=SUITE_IDS)
def test_session_roundtrip_and_tamper(suite):
    from pqchat.session import SecureSession, SessionError

    _, _, ri, rr = asyncio.run(_run_handshake(suite))
    si = SecureSession(ri, pad_block=256)
    sr = SecureSession(rr, pad_block=256)

    # initiator -> responder, several messages (ratchet advances)
    for n in range(3):
        body = si.seal(AppMessage.text(f"m{n}", 1, f"hello {n} ✨"))
        rdr = asyncio.StreamReader(); rdr.feed_data(encode_frame(MsgType.RECORD, body)); rdr.feed_eof()
        mtype, fbody = asyncio.run(read_frame(rdr))
        assert mtype == MsgType.RECORD
        got = sr.open(fbody)
        assert got.kind == AppKind.TEXT and got.body.decode() == f"hello {n} ✨"

    # responder -> initiator direction works too
    back = sr.seal(AppMessage.text("b", 1, "pong"))
    assert si.open(back).body.decode() == "pong"

    # a flipped byte must be rejected
    bad = bytearray(si.seal(AppMessage.text("x", 1, "tamper")))
    bad[-1] ^= 0x01
    with pytest.raises(SessionError):
        sr.open(bytes(bad))


def test_wrong_passphrase_fails_cleanly():
    from pqchat import handshake as HS

    with pytest.raises(HS.PassphraseError):
        asyncio.run(_run_handshake(SUITES[0], psk_i="hunter2", psk_r="different"))


# --------------------------------------------------------------------------- #
# file transfer: chunk, fan-in, integrity
# --------------------------------------------------------------------------- #
def test_file_transfer_roundtrip(tmp_path):
    from pqchat.filexfer import FileTransferManager

    src = tmp_path / "payload.bin"
    src.write_bytes(os.urandom(200_000))  # ~3 chunks
    dl = tmp_path / "downloads"; dl.mkdir()

    events = []
    recv = FileTransferManager(dl, emit=events.append)
    out = FileTransferManager(tmp_path / "out", emit=lambda e: None).make_offer(src)

    recv.handle_incoming("fpr-sender", "alice", out.offer)
    for chunk in out.chunks():
        recv.handle_incoming("fpr-sender", "alice", chunk)

    written = dl / out.name
    assert written.exists() and written.read_bytes() == src.read_bytes()
    assert crypto.sha256(written.read_bytes()).hex() == out.sha256


# --------------------------------------------------------------------------- #
# full stack: two real nodes over loopback (mDNS disabled, seed peer)
# --------------------------------------------------------------------------- #
async def _two_node_exchange(suite):
    from pqchat import keystore as KS
    from pqchat.config import NodeConfig
    from pqchat.node import Node
    from pqchat.events import EventKind

    tmp = Path(tempfile.mkdtemp())

    def mk(nick):
        ident = KS.generate_identity(suite.sig_name)
        kp = KS.KnownPeers(tmp / f"{nick}.json")
        cfg = NodeConfig(nickname=nick, room="dev", kem=suite.kem_name,
                         sig=suite.sig_name, aead=suite.aead_name,
                         listen_host="127.0.0.1", listen_port=0,
                         advertise_mdns=False, discover_mdns=False)
        return Node(cfg, ident, kp), cfg

    a, _ = mk("alice")
    await a.start()
    b, bcfg = mk("bob")
    bcfg.seed_peers = [f"127.0.0.1:{a.listen_port}"]
    await b.start()

    async def wait_message(node, want):
        for _ in range(200):
            ev = await asyncio.wait_for(node.next_event(), timeout=10)
            if ev.kind == EventKind.MESSAGE and ev.text == want:
                return ev
        raise AssertionError("message not received")

    await asyncio.sleep(0.3)  # let the mesh form
    await a.send_text("hello bob")
    ev = await wait_message(b, "hello bob")
    assert ev.sender_nick == "alice"
    await b.send_text("hi alice")
    ev2 = await wait_message(a, "hi alice")
    assert ev2.sender_nick == "bob"

    await a.stop(); await b.stop()
    return True


@pytest.mark.parametrize("suite", [SUITES[0], SUITES[1]], ids=[SUITES[0].id, SUITES[1].id])
def test_two_node_end_to_end(suite):
    assert asyncio.run(_two_node_exchange(suite))
