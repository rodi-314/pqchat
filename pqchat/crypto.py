"""
pqchat.crypto — Post-quantum cryptographic suite registry for PQChat.

This module is the single, self-contained security core that every other
module binds to. It wraps three families of primitives behind small, uniform
abstractions so the rest of the application never touches a vendor API directly:

    KEM   key establishment      ML-KEM-512/768/1024  +  hybrid x25519mlkem768
    SIG   identity signatures    SLH-DSA (SPHINCS+)   +  ML-DSA-44/65/87
    AEAD  record encryption      ChaCha20-Poly1305    +  AES-256-GCM
    KDF   key schedule           HKDF-SHA-256

Backends:
    * pqcrypto    -> ML-KEM, ML-DSA, SLH-DSA (PQClean, NIST FIPS 203/204/205)
    * cryptography -> X25519 (classical half of the hybrid), HKDF, AEAD

Design notes
------------
* A `CipherSuite` bundles one KEM + one SIG + one AEAD and is identified by a
  stable string id such as ``mlkem768+slhdsa128f+chacha20poly1305``. The id is
  advertised on the wire / over mDNS so a room can refuse mismatched peers
  (this prevents silent downgrade attacks — there is no in-band negotiation).
* The hybrid KEM follows the TLS ``X25519MLKEM768`` construction: the combined
  shared secret fed to the KDF is ``mlkem_ss || x25519_ss`` (ML-KEM first).
  It is never used as a key directly; it is always IKM into HKDF together with
  a transcript hash, so the combiner is transcript-bound.
* Everything here is stateless and side-effect free except key generation,
  which uses the backends' CSPRNGs.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from importlib import import_module
from typing import Callable, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Domain-separation label prefix; bump the version on any wire-breaking change.
PROTOCOL_LABEL = b"PQChat/1"

KeyPair = Tuple[bytes, bytes]  # (public_key, secret_key)


# ---------------------------------------------------------------------------
# KEM abstraction
# ---------------------------------------------------------------------------
class KEM:
    """A key-encapsulation mechanism.

    keygen()            -> (public_key, secret_key)
    encapsulate(pk)     -> (ciphertext, shared_secret)
    decapsulate(sk, ct) -> shared_secret
    """

    name: str
    public_key_size: int
    secret_key_size: int
    ciphertext_size: int
    shared_secret_size: int

    def keygen(self) -> KeyPair:  # pragma: no cover - interface
        raise NotImplementedError

    def encapsulate(self, public_key: bytes) -> Tuple[bytes, bytes]:  # pragma: no cover
        raise NotImplementedError

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:  # pragma: no cover
        raise NotImplementedError


class _MlKem(KEM):
    """Pure ML-KEM (FIPS 203) backed by pqcrypto."""

    def __init__(self, name: str, module_name: str):
        self.name = name
        self._m = import_module(module_name)
        self.public_key_size = self._m.PUBLIC_KEY_SIZE
        self.secret_key_size = self._m.SECRET_KEY_SIZE
        self.ciphertext_size = self._m.CIPHERTEXT_SIZE
        self.shared_secret_size = self._m.PLAINTEXT_SIZE  # KEM shared-secret length

    def keygen(self) -> KeyPair:
        pk, sk = self._m.generate_keypair()
        return pk, sk

    def encapsulate(self, public_key: bytes) -> Tuple[bytes, bytes]:
        if len(public_key) != self.public_key_size:
            raise ValueError(f"{self.name}: bad public key length {len(public_key)}")
        ct, ss = self._m.encrypt(public_key)
        return ct, ss

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if len(ciphertext) != self.ciphertext_size:
            raise ValueError(f"{self.name}: bad ciphertext length {len(ciphertext)}")
        return self._m.decrypt(secret_key, ciphertext)


_X25519_LEN = 32


class _HybridX25519MlKem(KEM):
    """Hybrid KEM: X25519 (classical) + ML-KEM (post-quantum).

    Wire encodings (fixed-length concatenations, ML-KEM part first):
        public_key  = mlkem_pk || x25519_pk          (1184 + 32 for ml-kem-768)
        secret_key  = mlkem_sk || x25519_sk_raw       (2400 + 32)
        ciphertext  = mlkem_ct || x25519_eph_pk       (1088 + 32)
    Combined shared secret = mlkem_ss || x25519_ss     (32 + 32 = 64 bytes).
    """

    def __init__(self, name: str, mlkem_module: str):
        self.name = name
        self._mlkem = _MlKem(f"{name}:mlkem", mlkem_module)
        self.public_key_size = self._mlkem.public_key_size + _X25519_LEN
        self.secret_key_size = self._mlkem.secret_key_size + _X25519_LEN
        self.ciphertext_size = self._mlkem.ciphertext_size + _X25519_LEN
        self.shared_secret_size = self._mlkem.shared_secret_size + _X25519_LEN

    @staticmethod
    def _x_pub_raw(pub: X25519PublicKey) -> bytes:
        return pub.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @staticmethod
    def _x_priv_raw(priv: X25519PrivateKey) -> bytes:
        return priv.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )

    def keygen(self) -> KeyPair:
        mlkem_pk, mlkem_sk = self._mlkem.keygen()
        x_priv = X25519PrivateKey.generate()
        x_pub_raw = self._x_pub_raw(x_priv.public_key())
        x_priv_raw = self._x_priv_raw(x_priv)
        return mlkem_pk + x_pub_raw, mlkem_sk + x_priv_raw

    def encapsulate(self, public_key: bytes) -> Tuple[bytes, bytes]:
        if len(public_key) != self.public_key_size:
            raise ValueError(f"{self.name}: bad public key length {len(public_key)}")
        mlkem_pk = public_key[: self._mlkem.public_key_size]
        x_pub_raw = public_key[self._mlkem.public_key_size :]
        mlkem_ct, mlkem_ss = self._mlkem.encapsulate(mlkem_pk)
        eph = X25519PrivateKey.generate()
        peer_pub = X25519PublicKey.from_public_bytes(x_pub_raw)
        x_ss = eph.exchange(peer_pub)
        ct = mlkem_ct + self._x_pub_raw(eph.public_key())
        return ct, mlkem_ss + x_ss

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if len(ciphertext) != self.ciphertext_size:
            raise ValueError(f"{self.name}: bad ciphertext length {len(ciphertext)}")
        mlkem_sk = secret_key[: self._mlkem.secret_key_size]
        x_priv_raw = secret_key[self._mlkem.secret_key_size :]
        mlkem_ct = ciphertext[: self._mlkem.ciphertext_size]
        x_eph_pub = ciphertext[self._mlkem.ciphertext_size :]
        mlkem_ss = self._mlkem.decapsulate(mlkem_sk, mlkem_ct)
        priv = X25519PrivateKey.from_private_bytes(x_priv_raw)
        x_ss = priv.exchange(X25519PublicKey.from_public_bytes(x_eph_pub))
        return mlkem_ss + x_ss


# ---------------------------------------------------------------------------
# Signature abstraction
# ---------------------------------------------------------------------------
class SIG:
    """A digital-signature scheme.

    keygen()                 -> (public_key, secret_key)
    sign(sk, message)        -> signature
    verify(pk, message, sig) -> bool   (never raises on a bad signature)
    """

    name: str
    public_key_size: int
    secret_key_size: int
    signature_size: int

    def keygen(self) -> KeyPair:  # pragma: no cover - interface
        raise NotImplementedError

    def sign(self, secret_key: bytes, message: bytes) -> bytes:  # pragma: no cover
        raise NotImplementedError

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:  # pragma: no cover
        raise NotImplementedError


class _PqSig(SIG):
    """SLH-DSA / ML-DSA signature backed by pqcrypto."""

    def __init__(self, name: str, module_name: str):
        self.name = name
        self._m = import_module(module_name)
        self.public_key_size = self._m.PUBLIC_KEY_SIZE
        self.secret_key_size = self._m.SECRET_KEY_SIZE
        # pqcrypto exposes the *maximum* signature size; SLH-DSA/ML-DSA are
        # fixed-length so this is exact.
        self.signature_size = getattr(self._m, "SIGNATURE_SIZE", 0)

    def keygen(self) -> KeyPair:
        pk, sk = self._m.generate_keypair()
        return pk, sk

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        return self._m.sign(secret_key, message)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            result = self._m.verify(public_key, message, signature)
        except Exception:
            return False
        # pqcrypto returns True on success; treat an explicit False/None as failure.
        return result is True


# ---------------------------------------------------------------------------
# AEAD abstraction
# ---------------------------------------------------------------------------
class AEAD:
    """An authenticated cipher with associated data. 32-byte key, 12-byte nonce."""

    name: str
    key_size: int = 32
    nonce_size: int = 12
    tag_size: int = 16

    def __init__(self, name: str, factory: Callable[[bytes], object]):
        self.name = name
        self._factory = factory

    def encrypt(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
        return self._factory(key).encrypt(nonce, plaintext, aad)

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
        # Raises cryptography.exceptions.InvalidTag on auth failure (caller handles).
        return self._factory(key).decrypt(nonce, ciphertext, aad)


# ---------------------------------------------------------------------------
# KDF + hashing helpers
# ---------------------------------------------------------------------------
def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA-256. `info` should be domain-separated with PROTOCOL_LABEL."""
    return HKDF(algorithm=SHA256(), length=length, salt=salt, info=info).derive(ikm)


def sha256(*chunks: bytes) -> bytes:
    h = hashlib.sha256()
    for c in chunks:
        h.update(c)
    return h.digest()


def constant_time_eq(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# Identity fingerprints ("safety numbers")
# ---------------------------------------------------------------------------
def fingerprint_bytes(sig_alg: str, identity_public_key: bytes) -> bytes:
    """Stable 32-byte identity digest bound to the signature algorithm."""
    return sha256(
        PROTOCOL_LABEL,
        b"\x00identity\x00",
        sig_alg.encode("ascii"),
        b"\x00",
        identity_public_key,
    )


def fingerprint(sig_alg: str, identity_public_key: bytes, groups: int = 8) -> str:
    """Human-comparable fingerprint, e.g. ``7F3A-91C4-2E08-...`` (8 groups)."""
    digest = fingerprint_bytes(sig_alg, identity_public_key)
    hexs = digest[: groups * 2].hex().upper()
    return "-".join(hexs[i : i + 4] for i in range(0, groups * 4, 4))


# ---------------------------------------------------------------------------
# Registries
# ---------------------------------------------------------------------------
_KEM_FACTORIES: dict[str, Callable[[], KEM]] = {
    "mlkem512": lambda: _MlKem("mlkem512", "pqcrypto.kem.ml_kem_512"),
    "mlkem768": lambda: _MlKem("mlkem768", "pqcrypto.kem.ml_kem_768"),
    "mlkem1024": lambda: _MlKem("mlkem1024", "pqcrypto.kem.ml_kem_1024"),
    "x25519mlkem768": lambda: _HybridX25519MlKem(
        "x25519mlkem768", "pqcrypto.kem.ml_kem_768"
    ),
}

# SLH-DSA (FIPS 205) uses PQClean's *_simple instances. ML-DSA is FIPS 204.
_SIG_FACTORIES: dict[str, Callable[[], SIG]] = {
    "slhdsa128f": lambda: _PqSig("slhdsa128f", "pqcrypto.sign.sphincs_sha2_128f_simple"),
    "slhdsa192f": lambda: _PqSig("slhdsa192f", "pqcrypto.sign.sphincs_sha2_192f_simple"),
    "slhdsa256f": lambda: _PqSig("slhdsa256f", "pqcrypto.sign.sphincs_sha2_256f_simple"),
    "slhdsa128s": lambda: _PqSig("slhdsa128s", "pqcrypto.sign.sphincs_sha2_128s_simple"),
    "mldsa44": lambda: _PqSig("mldsa44", "pqcrypto.sign.ml_dsa_44"),
    "mldsa65": lambda: _PqSig("mldsa65", "pqcrypto.sign.ml_dsa_65"),
    "mldsa87": lambda: _PqSig("mldsa87", "pqcrypto.sign.ml_dsa_87"),
}

_AEAD_FACTORIES: dict[str, Callable[[], AEAD]] = {
    "chacha20poly1305": lambda: AEAD("chacha20poly1305", ChaCha20Poly1305),
    "aes256gcm": lambda: AEAD("aes256gcm", AESGCM),
}

# Friendly aliases accepted on the CLI / config.
KEM_ALIASES = {
    "ml-kem-512": "mlkem512", "ml-kem-768": "mlkem768", "ml-kem-1024": "mlkem1024",
    "mlkem-512": "mlkem512", "mlkem-768": "mlkem768", "mlkem-1024": "mlkem1024",
    "kyber768": "mlkem768", "hybrid": "x25519mlkem768",
    "x25519-mlkem768": "x25519mlkem768",
}
SIG_ALIASES = {
    "slh-dsa": "slhdsa128f", "slhdsa": "slhdsa128f",
    "slh-dsa-128f": "slhdsa128f", "slh-dsa-192f": "slhdsa192f",
    "slh-dsa-256f": "slhdsa256f", "slh-dsa-128s": "slhdsa128s",
    "sphincs+": "slhdsa128f",
    "ml-dsa-44": "mldsa44", "ml-dsa-65": "mldsa65", "ml-dsa-87": "mldsa87",
    "mldsa": "mldsa65", "dilithium3": "mldsa65",
}
AEAD_ALIASES = {
    "chacha20-poly1305": "chacha20poly1305", "chacha": "chacha20poly1305",
    "aes-256-gcm": "aes256gcm", "aesgcm": "aes256gcm", "aes": "aes256gcm",
}

# Defaults requested for PQChat: ML-KEM-768 + SLH-DSA + ChaCha20-Poly1305.
DEFAULT_KEM = "mlkem768"
DEFAULT_SIG = "slhdsa128f"
DEFAULT_AEAD = "chacha20poly1305"


def resolve_kem_name(name: str) -> str:
    n = name.strip().lower()
    n = KEM_ALIASES.get(n, n)
    if n not in _KEM_FACTORIES:
        raise ValueError(f"unknown KEM '{name}'. choices: {sorted(_KEM_FACTORIES)}")
    return n


def resolve_sig_name(name: str) -> str:
    n = name.strip().lower()
    n = SIG_ALIASES.get(n, n)
    if n not in _SIG_FACTORIES:
        raise ValueError(f"unknown signature '{name}'. choices: {sorted(_SIG_FACTORIES)}")
    return n


def resolve_aead_name(name: str) -> str:
    n = name.strip().lower()
    n = AEAD_ALIASES.get(n, n)
    if n not in _AEAD_FACTORIES:
        raise ValueError(f"unknown AEAD '{name}'. choices: {sorted(_AEAD_FACTORIES)}")
    return n


def get_kem(name: str) -> KEM:
    return _KEM_FACTORIES[resolve_kem_name(name)]()


def get_sig(name: str) -> SIG:
    return _SIG_FACTORIES[resolve_sig_name(name)]()


def get_aead(name: str) -> AEAD:
    return _AEAD_FACTORIES[resolve_aead_name(name)]()


def available() -> dict[str, list[str]]:
    return {
        "kem": sorted(_KEM_FACTORIES),
        "sig": sorted(_SIG_FACTORIES),
        "aead": sorted(_AEAD_FACTORIES),
    }


# ---------------------------------------------------------------------------
# CipherSuite
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CipherSuite:
    """An immutable (KEM, SIG, AEAD) bundle, identified by a stable string id."""

    kem_name: str
    sig_name: str
    aead_name: str

    @property
    def id(self) -> str:
        return f"{self.kem_name}+{self.sig_name}+{self.aead_name}"

    def kem(self) -> KEM:
        return get_kem(self.kem_name)

    def sig(self) -> SIG:
        return get_sig(self.sig_name)

    def aead(self) -> AEAD:
        return get_aead(self.aead_name)

    @classmethod
    def from_names(
        cls,
        kem: str = DEFAULT_KEM,
        sig: str = DEFAULT_SIG,
        aead: str = DEFAULT_AEAD,
    ) -> "CipherSuite":
        return cls(resolve_kem_name(kem), resolve_sig_name(sig), resolve_aead_name(aead))

    @classmethod
    def parse(cls, suite_id: str) -> "CipherSuite":
        parts = suite_id.split("+")
        if len(parts) != 3:
            raise ValueError(f"bad suite id '{suite_id}', expected KEM+SIG+AEAD")
        return cls.from_names(*parts)


def default_suite() -> CipherSuite:
    return CipherSuite.from_names()
