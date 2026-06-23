"""
pqchat.keystore — long-term identity keys and the TOFU peer store.

Responsibilities
----------------
* Generate / load / save the node's long-term **signature** identity keypair
  (SLH-DSA by default; ML-DSA optional). The secret key is encrypted at rest
  with a passphrase-derived key (scrypt -> AEAD); if no passphrase is given the
  file is written 0600 in cleartext and the caller is warned.
* Maintain the **known_peers** trust-on-first-use store: pin a peer's
  fingerprint on first contact and detect changes afterwards.

Implementation contract (for the on-disk encrypted identity file, JSON):
    {
      "v": 1, "sig_alg": "slhdsa128f", "public_key": "<hex>",
      "enc": "scrypt-aead" | "none",
      "kdf": {"salt": "<hex>", "n": 2**15, "r": 8, "p": 1},   # when encrypted
      "aead": "chacha20poly1305", "nonce": "<hex>", "ct": "<hex>"  # encrypts secret_key
    }
The public identity file (identity.pub) stores {"sig_alg", "public_key"} so the
fingerprint can be shown without unlocking the secret key.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import crypto

# scrypt KDF parameters for passphrase-derived encryption keys. N=2**16 (~64 MiB)
# is a meaningful step up from 2**15; the stored params let older files still load.
_SCRYPT_N = 2 ** 16
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_SALT_LEN = 16
_AEAD_KEY_LEN = 32
_AEAD_NONCE_LEN = 12
_KDF_AEAD_NAME = "chacha20poly1305"


def _chmod_600(path: Path) -> None:
    """Best-effort restrict file permissions to owner read/write."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _scrypt_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    kdf = Scrypt(salt=salt, length=_AEAD_KEY_LEN, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def _atomic_write_json(path: Path, data: dict) -> None:
    """Write JSON to `path` atomically with 0600 perms from creation onward.

    The temp file is created via O_CREAT|O_EXCL with mode 0600 so the secret key
    is never momentarily world/group-readable (a write-then-chmod race).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2).encode("utf-8")
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{os.urandom(4).hex()}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    _chmod_600(path)


class KeystoreError(Exception):
    pass


class BadPassphraseError(KeystoreError):
    """Raised when the identity file cannot be decrypted with the passphrase."""


class FingerprintChangedError(KeystoreError):
    """Raised in strict mode when a known peer presents a different identity."""


@dataclass(frozen=True)
class PublicIdentity:
    """A peer's public identity: signature algorithm + public key."""

    sig_alg: str
    public_key: bytes

    @property
    def fingerprint(self) -> str:
        return crypto.fingerprint(self.sig_alg, self.public_key)


@dataclass(frozen=True)
class Identity:
    """This node's full identity (public + secret signature key)."""

    sig_alg: str
    public_key: bytes
    secret_key: bytes

    @property
    def fingerprint(self) -> str:
        return crypto.fingerprint(self.sig_alg, self.public_key)

    def public(self) -> PublicIdentity:
        return PublicIdentity(self.sig_alg, self.public_key)

    def signer(self) -> "crypto.SIG":
        return crypto.get_sig(self.sig_alg)


# --- identity lifecycle -----------------------------------------------------
def generate_identity(sig_alg: str = crypto.DEFAULT_SIG) -> Identity:
    """Create a fresh long-term signature identity for the given algorithm."""
    sig = crypto.get_sig(sig_alg)
    pk, sk = sig.keygen()
    # Normalize to the canonical resolved name so the stored alg matches the suite.
    return Identity(sig.name, pk, sk)


def save_identity(identity: Identity, key_path: Path, pub_path: Path,
                  passphrase: Optional[str]) -> None:
    """Persist `identity`, encrypting the secret key when a passphrase is given."""
    # Public identity file: readable without the passphrase.
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    pub_doc = {
        "sig_alg": identity.sig_alg,
        "public_key": identity.public_key.hex(),
    }
    _atomic_write_json(pub_path, pub_doc)

    key_doc: dict = {
        "v": 1,
        "sig_alg": identity.sig_alg,
        "public_key": identity.public_key.hex(),
    }
    if passphrase:
        salt = os.urandom(_SCRYPT_SALT_LEN)
        key = _scrypt_key(passphrase, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
        nonce = os.urandom(_AEAD_NONCE_LEN)
        ct = ChaCha20Poly1305(key).encrypt(nonce, identity.secret_key, None)
        key_doc.update(
            enc="scrypt-aead",
            kdf={"salt": salt.hex(), "n": _SCRYPT_N, "r": _SCRYPT_R, "p": _SCRYPT_P},
            aead=_KDF_AEAD_NAME,
            nonce=nonce.hex(),
            ct=ct.hex(),
        )
    else:
        key_doc.update(enc="none", secret_key=identity.secret_key.hex())

    _atomic_write_json(key_path, key_doc)


def load_identity(key_path: Path, passphrase: Optional[str]) -> Identity:
    """Load and (if encrypted) decrypt the identity. Raises BadPassphraseError."""
    doc = json.loads(Path(key_path).read_text(encoding="utf-8"))
    sig_alg = doc["sig_alg"]
    public_key = bytes.fromhex(doc["public_key"])
    enc = doc.get("enc", "none")

    if enc == "none":
        secret_key = bytes.fromhex(doc["secret_key"])
    elif enc == "scrypt-aead":
        if not passphrase:
            raise BadPassphraseError("passphrase required to decrypt identity")
        kdf = doc["kdf"]
        salt = bytes.fromhex(kdf["salt"])
        key = _scrypt_key(passphrase, salt, kdf["n"], kdf["r"], kdf["p"])
        nonce = bytes.fromhex(doc["nonce"])
        ct = bytes.fromhex(doc["ct"])
        try:
            secret_key = ChaCha20Poly1305(key).decrypt(nonce, ct, None)
        except Exception as exc:  # noqa: BLE001 - fail closed (InvalidTag etc.)
            raise BadPassphraseError("could not decrypt identity") from exc
    else:
        raise KeystoreError(f"unknown identity encryption '{enc}'")

    return Identity(sig_alg, public_key, secret_key)


def load_public_identity(pub_path: Path) -> PublicIdentity:
    doc = json.loads(Path(pub_path).read_text(encoding="utf-8"))
    return PublicIdentity(doc["sig_alg"], bytes.fromhex(doc["public_key"]))


def identity_exists(key_path: Path) -> bool:
    return Path(key_path).exists()


# --- TOFU known-peers store -------------------------------------------------
class KnownPeers:
    """Trust-on-first-use store mapping fingerprint -> pinned peer record.

    JSON file: { "<fingerprint>": {"nickname","sig_alg","first_seen","last_seen"} }
    """

    def __init__(self, path: Path):
        self.path = Path(path)
        self._peers: dict[str, dict] = {}
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._peers = data
            except (OSError, ValueError):
                self._peers = {}

    def is_known(self, fingerprint: str) -> bool:
        return fingerprint in self._peers

    def get(self, fingerprint: str) -> Optional[dict]:
        rec = self._peers.get(fingerprint)
        return dict(rec) if rec is not None else None

    def pin(self, identity: PublicIdentity, nickname: str) -> None:
        """Record a peer as seen (first-use). Preserves an existing verified flag."""
        now = time.time()
        fpr = identity.fingerprint
        existing = self._peers.get(fpr)
        self._peers[fpr] = {
            "nickname": nickname,
            "sig_alg": identity.sig_alg,
            "first_seen": existing["first_seen"] if existing else now,
            "last_seen": now,
            # "verified" means a human compared the safety number out-of-band.
            # Pinning (TOFU) alone never sets it true.
            "verified": bool(existing.get("verified")) if existing else False,
        }
        self._save()

    def is_verified(self, fingerprint: str) -> bool:
        """True only if this fingerprint was explicitly marked verified."""
        rec = self._peers.get(fingerprint)
        return bool(rec and rec.get("verified"))

    def mark_verified(self, fingerprint: str) -> bool:
        """Mark a pinned peer as out-of-band verified. Returns False if unknown."""
        rec = self._peers.get(fingerprint)
        if rec is None:
            return False
        rec["verified"] = True
        self._save()
        return True

    def fingerprint_for_nick(self, nickname: str) -> Optional[str]:
        """Return the pinned fingerprint for a nickname, if exactly one exists."""
        hits = [f for f, r in self._peers.items() if r.get("nickname") == nickname]
        return hits[0] if len(hits) == 1 else None

    def verify_or_pin(self, identity: PublicIdentity, nickname: str,
                      strict: bool = True) -> str:
        """Pin/refresh a peer and classify the contact.

        Returns:
          'known'       this exact fingerprint was already pinned;
          'new'         first time we have seen this fingerprint;
          'nick-reused' new fingerprint, but the nickname is already pinned to a
                        *different* identity (possible impersonation) — pinned
                        anyway so the caller can warn.
        In strict mode the 'nick-reused' case raises FingerprintChangedError
        instead of pinning, so the caller refuses the connection.
        """
        fpr = identity.fingerprint
        rec = self._peers.get(fpr)
        if rec is not None:
            rec["nickname"] = nickname
            rec["sig_alg"] = identity.sig_alg
            rec["last_seen"] = time.time()
            self._save()
            return "known"

        # New fingerprint. Is this nickname already bound to a different identity?
        clash = [f for f, r in self._peers.items()
                 if r.get("nickname") == nickname and f != fpr]
        if clash:
            if strict:
                raise FingerprintChangedError(
                    f"nickname {nickname!r} is already pinned to a different "
                    f"identity ({clash[0][:14]}…); refusing (possible impersonation)"
                )
            self.pin(identity, nickname)
            return "nick-reused"

        self.pin(identity, nickname)
        return "new"

    def all(self) -> list[dict]:
        out = []
        for fpr, rec in self._peers.items():
            entry = dict(rec)
            entry["fingerprint"] = fpr
            out.append(entry)
        return out

    def _save(self) -> None:
        _atomic_write_json(self.path, self._peers)
