"""
pqchat.handshake — mutually authenticated, post-quantum key agreement.

Protocol (PQChat/1), over an established TCP connection. The *dialer* is the
initiator (I); the *accepter* is the responder (R). All four flights are
plaintext on the wire; authenticity comes from the signatures and the
key-confirmation MACs, not from secrecy of the messages.

    1. I -> R   HelloI  {version, suite, room, nick, id_pk_I, eph_kem_pk_I, nonce_I, psk_required}
    2. R -> I   HelloR  {... id_pk_R, eph_kem_pk_R, nonce_R, kem_ct_R, sig_R}
                  R encapsulates to eph_kem_pk_I -> ss1
                  sig_R = Sign(id_sk_R, "PQChat/1 resp" || H(HelloI || HelloR.core))
    3. I -> R   AuthI   {kem_ct_I, sig_I, confirm_I}
                  I encapsulates to eph_kem_pk_R -> ss2 ; I decapsulates kem_ct_R -> ss1
                  sig_I = Sign(id_sk_I, "PQChat/1 init" || transcript)
                  confirm_I = MAC(confirm_key, "I" || transcript)
    4. R -> I   ConfirmR {confirm_R = MAC(confirm_key, "R" || transcript)}

Key schedule (identical on both ends):
    transcript     = SHA256(PROTOCOL_LABEL || HelloI || HelloR || kem_ct_I)
    psk            = derive_psk(passphrase, room)   # 32B; fixed constant if no passphrase
    master_secret  = HKDF(ikm = ss1 || ss2 || psk, salt = transcript, info = LABEL||"master")
    confirm_key    = HKDF(master_secret, transcript, LABEL||"confirm")
    key_i2r, n_i2r = HKDF(master_secret, transcript, LABEL||"i2r")   # 32B key + 12B nonce base
    key_r2i, n_r2i = HKDF(master_secret, transcript, LABEL||"r2i")

Security properties the implementation MUST uphold:
* Both signatures cover the transcript, which includes both ephemeral KEM public
  keys -> an active MITM cannot substitute keys without breaking a signature.
* Ephemeral KEM keys are fresh per connection -> forward secrecy.
* `confirm_I`/`confirm_R` prove both sides derived the same `master_secret`,
  catching a wrong passphrase (PSK) or any key-schedule divergence with a clean
  PassphraseError rather than a confusing later decrypt failure.
* The advertised `suite_id` must equal the local suite; mismatch -> SuiteMismatchError.
"""

from __future__ import annotations

import asyncio
import hmac
import os
from dataclasses import dataclass
from typing import Optional

from . import crypto
from .keystore import Identity, PublicIdentity
from .protocol import (
    AuthI,
    ConfirmR,
    HelloI,
    HelloR,
    MsgType,
    encode_frame,
    read_frame,
)


class HandshakeError(Exception):
    pass


class SuiteMismatchError(HandshakeError):
    pass


class AuthenticationError(HandshakeError):
    """A signature or transcript check failed (possible MITM)."""


class PassphraseError(HandshakeError):
    """Key confirmation failed — wrong room passphrase or tampering."""


@dataclass
class HandshakeResult:
    """Output of a completed handshake; consumed by `session.SecureSession`.

    `send_*` are the keys this side uses to encrypt outgoing records; `recv_*`
    decrypt incoming ones (the two are swapped between initiator and responder).
    """

    peer_identity: PublicIdentity
    peer_nickname: str
    suite: crypto.CipherSuite
    send_key: bytes
    recv_key: bytes
    send_nonce_base: bytes
    recv_nonce_base: bytes
    transcript_hash: bytes
    is_initiator: bool


_NONCE_LEN = 32


def derive_psk(passphrase: Optional[str], room: str) -> bytes:
    """Derive a 32-byte PSK from the room passphrase (or a fixed no-PSK constant).

    When `passphrase` is None/empty, returns a fixed domain-separated constant so
    the key schedule is well defined but provides no gating.
    """
    if not passphrase:
        return crypto.hkdf(b"", b"", crypto.PROTOCOL_LABEL + b" nopsk", 32)
    return crypto.hkdf(
        passphrase.encode("utf-8"),
        salt=("pqchat-psk:" + room).encode("utf-8"),
        info=crypto.PROTOCOL_LABEL + b" psk",
        length=32,
    )


def _key_schedule(
    *,
    ss1: bytes,
    ss2: bytes,
    psk: bytes,
    transcript: bytes,
) -> tuple[bytes, bytes, bytes, bytes, bytes, bytes]:
    """Derive (confirm_key, key_i2r, nbase_i2r, key_r2i, nbase_r2i, master)."""
    master = crypto.hkdf(
        ss1 + ss2 + psk,
        salt=transcript,
        info=crypto.PROTOCOL_LABEL + b" master",
        length=32,
    )
    confirm_key = crypto.hkdf(
        master, transcript, crypto.PROTOCOL_LABEL + b" confirm", 32
    )
    i2r = crypto.hkdf(master, transcript, crypto.PROTOCOL_LABEL + b" i2r", 44)
    r2i = crypto.hkdf(master, transcript, crypto.PROTOCOL_LABEL + b" r2i", 44)
    return confirm_key, i2r[:32], i2r[32:], r2i[:32], r2i[32:], master


def _confirm_mac(confirm_key: bytes, tag: bytes, transcript: bytes) -> bytes:
    return hmac.new(confirm_key, tag + transcript, "sha256").digest()


async def _read(
    reader: asyncio.StreamReader, timeout: float
) -> tuple[int, bytes]:
    return await asyncio.wait_for(read_frame(reader), timeout)


def _check_compat(
    msg, *, suite: crypto.CipherSuite, room: str
) -> None:
    """Validate version/suite/room of a received hello; fail closed."""
    if msg.version != crypto.PROTOCOL_LABEL.decode("ascii"):
        raise HandshakeError(f"protocol version mismatch: {msg.version!r}")
    if msg.suite_id != suite.id:
        raise SuiteMismatchError(
            f"peer suite {msg.suite_id!r} != local {suite.id!r}"
        )
    if msg.room != room:
        raise HandshakeError(f"room mismatch: {msg.room!r} != {room!r}")


async def initiate(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    identity: Identity,
    suite: crypto.CipherSuite,
    room: str,
    nickname: str,
    passphrase: Optional[str] = None,
    timeout: float = 15.0,
) -> HandshakeResult:
    """Run the initiator side of the handshake. Raises HandshakeError subclasses."""
    kem = suite.kem()
    sig = suite.sig()

    # Flight 1: HelloI -> R, with a fresh ephemeral KEM keypair.
    eph_pk_i, eph_sk_i = kem.keygen()
    hello_i = HelloI(
        version=crypto.PROTOCOL_LABEL.decode("ascii"),
        suite_id=suite.id,
        room=room,
        nickname=nickname,
        identity_pubkey=identity.public_key,
        eph_kem_pubkey=eph_pk_i,
        nonce=os.urandom(_NONCE_LEN),
        psk_required=bool(passphrase),
    )
    writer.write(encode_frame(MsgType.HELLO_I, hello_i.encode()))
    await writer.drain()

    # Flight 2: receive HelloR.
    mtype, body = await _read(reader, timeout)
    if mtype != MsgType.HELLO_R:
        raise HandshakeError(f"expected HELLO_R, got {mtype}")
    hello_r = HelloR.decode(body)
    _check_compat(hello_r, suite=suite, room=room)
    peer_id_pk = hello_r.identity_pubkey

    # Verify responder signature over the partial transcript.
    transcript_partial = crypto.sha256(
        crypto.PROTOCOL_LABEL, hello_i.encode(), hello_r.core()
    )
    if not sig.verify(
        peer_id_pk,
        crypto.PROTOCOL_LABEL + b" resp" + transcript_partial,
        hello_r.signature,
    ):
        raise AuthenticationError("responder signature verification failed")

    # KEM: decapsulate R's ciphertext (ss1), encapsulate to R's eph key (ss2).
    ss1 = kem.decapsulate(eph_sk_i, hello_r.kem_ciphertext)
    kem_ct_i, ss2 = kem.encapsulate(hello_r.eph_kem_pubkey)

    # Full transcript binds both helloes and the initiator's KEM ciphertext.
    transcript = crypto.sha256(
        crypto.PROTOCOL_LABEL, hello_i.encode(), hello_r.encode(), kem_ct_i
    )

    psk = derive_psk(passphrase, room)
    confirm_key, key_i2r, nb_i2r, key_r2i, nb_r2i, _ = _key_schedule(
        ss1=ss1, ss2=ss2, psk=psk, transcript=transcript
    )

    # Sign the full transcript and produce key confirmation.
    sig_i = sig.sign(
        identity.secret_key, crypto.PROTOCOL_LABEL + b" init" + transcript
    )
    confirm_i = _confirm_mac(confirm_key, b"I", transcript)

    # Flight 3: AuthI -> R.
    auth_i = AuthI(kem_ciphertext=kem_ct_i, signature=sig_i, confirm=confirm_i)
    writer.write(encode_frame(MsgType.AUTH_I, auth_i.encode()))
    await writer.drain()

    # Flight 4: receive ConfirmR and verify.
    mtype, body = await _read(reader, timeout)
    if mtype != MsgType.CONFIRM_R:
        raise HandshakeError(f"expected CONFIRM_R, got {mtype}")
    confirm_r_msg = ConfirmR.decode(body)
    expected_r = _confirm_mac(confirm_key, b"R", transcript)
    if not crypto.constant_time_eq(confirm_r_msg.confirm, expected_r):
        raise PassphraseError("responder key confirmation failed")

    return HandshakeResult(
        peer_identity=PublicIdentity(suite.sig_name, peer_id_pk),
        peer_nickname=hello_r.nickname,
        suite=suite,
        send_key=key_i2r,
        recv_key=key_r2i,
        send_nonce_base=nb_i2r,
        recv_nonce_base=nb_r2i,
        transcript_hash=transcript,
        is_initiator=True,
    )


async def respond(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    identity: Identity,
    suite: crypto.CipherSuite,
    room: str,
    nickname: str,
    passphrase: Optional[str] = None,
    timeout: float = 15.0,
) -> HandshakeResult:
    """Run the responder side of the handshake. Raises HandshakeError subclasses."""
    kem = suite.kem()
    sig = suite.sig()

    # Flight 1: receive HelloI.
    mtype, body = await _read(reader, timeout)
    if mtype != MsgType.HELLO_I:
        raise HandshakeError(f"expected HELLO_I, got {mtype}")
    hello_i = HelloI.decode(body)
    _check_compat(hello_i, suite=suite, room=room)
    peer_id_pk = hello_i.identity_pubkey

    # Fresh ephemeral keypair; encapsulate to initiator's eph key -> ss1.
    eph_pk_r, eph_sk_r = kem.keygen()
    kem_ct_r, ss1 = kem.encapsulate(hello_i.eph_kem_pubkey)

    # Build HelloR.core() and sign the partial transcript.
    hello_r = HelloR(
        version=crypto.PROTOCOL_LABEL.decode("ascii"),
        suite_id=suite.id,
        room=room,
        nickname=nickname,
        identity_pubkey=identity.public_key,
        eph_kem_pubkey=eph_pk_r,
        nonce=os.urandom(_NONCE_LEN),
        psk_required=bool(passphrase),
        kem_ciphertext=kem_ct_r,
        signature=b"",
    )
    transcript_partial = crypto.sha256(
        crypto.PROTOCOL_LABEL, hello_i.encode(), hello_r.core()
    )
    hello_r.signature = sig.sign(
        identity.secret_key,
        crypto.PROTOCOL_LABEL + b" resp" + transcript_partial,
    )

    # Flight 2: HelloR -> I.
    writer.write(encode_frame(MsgType.HELLO_R, hello_r.encode()))
    await writer.drain()

    # Flight 3: receive AuthI.
    mtype, body = await _read(reader, timeout)
    if mtype != MsgType.AUTH_I:
        raise HandshakeError(f"expected AUTH_I, got {mtype}")
    auth_i = AuthI.decode(body)

    # Decapsulate initiator's ciphertext -> ss2.
    ss2 = kem.decapsulate(eph_sk_r, auth_i.kem_ciphertext)

    transcript = crypto.sha256(
        crypto.PROTOCOL_LABEL, hello_i.encode(), hello_r.encode(),
        auth_i.kem_ciphertext,
    )

    # Verify initiator's signature over the full transcript.
    if not sig.verify(
        peer_id_pk,
        crypto.PROTOCOL_LABEL + b" init" + transcript,
        auth_i.signature,
    ):
        raise AuthenticationError("initiator signature verification failed")

    psk = derive_psk(passphrase, room)
    confirm_key, key_i2r, nb_i2r, key_r2i, nb_r2i, _ = _key_schedule(
        ss1=ss1, ss2=ss2, psk=psk, transcript=transcript
    )

    # Flight 4: ConfirmR -> I. Send our confirmation (derived from our own
    # master secret) *before* gating on the peer's, so that a passphrase /
    # key-schedule divergence is detected independently on BOTH ends: a wrong
    # PSK yields a different confirm_key here, so the initiator's check of this
    # MAC will also fail with PassphraseError rather than hanging. confirm_R
    # discloses nothing secret, and we still tear the session down below.
    confirm_r = _confirm_mac(confirm_key, b"R", transcript)
    writer.write(encode_frame(MsgType.CONFIRM_R, ConfirmR(confirm_r).encode()))
    await writer.drain()

    # Verify initiator's key confirmation (catches wrong passphrase / tampering).
    expected_i = _confirm_mac(confirm_key, b"I", transcript)
    if not crypto.constant_time_eq(auth_i.confirm, expected_i):
        raise PassphraseError("initiator key confirmation failed")

    return HandshakeResult(
        peer_identity=PublicIdentity(suite.sig_name, peer_id_pk),
        peer_nickname=hello_i.nickname,
        suite=suite,
        send_key=key_r2i,
        recv_key=key_i2r,
        send_nonce_base=nb_r2i,
        recv_nonce_base=nb_i2r,
        transcript_hash=transcript,
        is_initiator=False,
    )
