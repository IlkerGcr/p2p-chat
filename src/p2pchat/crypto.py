"""Authenticated key exchange and the AES-GCM record layer.

v1 used textbook Diffie-Hellman over ``PRIME = 19``, which yields one of nineteen
possible shared secrets, then stretched that single digit into a Triple-DES key with
``str(secret).ljust(24)``. It also had no notion of identity, so nothing stopped a
machine on the LAN from answering in someone else's name.

This module replaces that with a SIGMA-style authenticated handshake:

* Each user has a long-term **Ed25519 identity key**, generated once and stored in
  the state directory. Its fingerprint is what a peer verifies out of band.
* Each *session* uses a fresh **X25519 ephemeral key pair**, so recording today's
  traffic and stealing the identity key tomorrow does not reveal it -- forward secrecy.
* Both sides sign the handshake **transcript**, which binds both identities, both
  ephemeral public keys and both nonces together. A man in the middle cannot splice
  two separate handshakes without producing a signature it cannot forge.
* Traffic keys come from **HKDF-SHA256** over the raw X25519 output, one key per
  direction, and records are sealed with **AES-256-GCM** under a strictly increasing
  counter.

The handshake is deliberately a well-understood construction rather than an
invention. What it does *not* do is solve key distribution: see the threat model in
the README.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#: Domain separation. Changing the protocol changes these, so a v1 peer and a v2
#: peer can never derive the same keys by accident.
TRANSCRIPT_DOMAIN = b"p2pchat-handshake-v1"
TRAFFIC_KEY_INFO = b"p2pchat-traffic-keys-v1"
SAS_INFO = b"p2pchat-session-code-v1"

NONCE_SIZE = 32
KEY_SIZE = 32
GCM_NONCE_SIZE = 12
#: AES-GCM must never see the same (key, nonce) pair twice. Our nonce is a counter,
#: so the counter must not wrap.
MAX_SEQUENCE = (1 << (GCM_NONCE_SIZE * 8)) - 1


def _raw_public_bytes(key: Ed25519PublicKey | X25519PublicKey) -> bytes:
    """Serialise a public key to its bare 32 bytes, with no envelope or headers."""
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


class CryptoError(Exception):
    """Handshake or record-layer failure."""


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(text: str, *, expect: int | None = None) -> bytes:
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc:
        raise CryptoError(f"expected base64, got {text!r}") from exc
    if expect is not None and len(raw) != expect:
        raise CryptoError(f"expected {expect} bytes, got {len(raw)}")
    return raw


def format_fingerprint(public_key_bytes: bytes) -> str:
    """Render an identity key as a human-comparable fingerprint.

    Sixteen hex characters in four groups -- short enough to read aloud, long enough
    that forging a collision is not a weekend project.
    """
    digest = hashlib.sha256(public_key_bytes).hexdigest()[:16].upper()
    return " ".join(digest[i : i + 4] for i in range(0, 16, 4))


@dataclass(frozen=True, slots=True)
class Identity:
    """A long-term Ed25519 signing key that represents one user."""

    private_key: Ed25519PrivateKey

    @property
    def public_bytes(self) -> bytes:
        return _raw_public_bytes(self.private_key.public_key())

    @property
    def fingerprint(self) -> str:
        return format_fingerprint(self.public_bytes)

    def sign(self, message: bytes) -> bytes:
        return self.private_key.sign(message)

    @classmethod
    def generate(cls) -> Identity:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def load_or_create(cls, path: Path) -> Identity:
        """Load the identity at ``path``, generating and persisting one if absent."""
        if path.exists():
            raw = path.read_bytes()
            if len(raw) != 32:
                raise CryptoError(
                    f"{path} is not a valid identity key ({len(raw)} bytes, expected 32). "
                    "Delete it to generate a new identity."
                )
            return cls(Ed25519PrivateKey.from_private_bytes(raw))

        identity = cls.generate()
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = identity.private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        # Create with owner-only permissions rather than writing then chmod'ing,
        # so the key is never briefly world-readable. O_BINARY matters on Windows,
        # where the CRT would otherwise translate 0x0A bytes in the key to CRLF.
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags, 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
        return identity


def build_transcript(
    *,
    initiator_identity: bytes,
    initiator_ephemeral: bytes,
    initiator_nonce: bytes,
    responder_identity: bytes,
    responder_ephemeral: bytes,
    responder_nonce: bytes,
) -> bytes:
    """Hash everything both sides contributed to the handshake.

    Both parties sign this value. Because it covers both ephemeral public keys, an
    attacker who relays messages between two honest peers cannot substitute its own
    ephemeral key without invalidating the signatures.
    """
    digest = hashlib.sha256()
    digest.update(TRANSCRIPT_DOMAIN)
    for part in (
        initiator_identity,
        initiator_ephemeral,
        initiator_nonce,
        responder_identity,
        responder_ephemeral,
        responder_nonce,
    ):
        digest.update(len(part).to_bytes(2, "big"))
        digest.update(part)
    return digest.digest()


def _derive(shared_secret: bytes, transcript: bytes, info: bytes, length: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=transcript,
        info=info,
    ).derive(shared_secret)


def derive_traffic_keys(shared_secret: bytes, transcript: bytes) -> tuple[bytes, bytes]:
    """Split the DH output into (initiator->responder, responder->initiator) keys.

    Separate keys per direction mean each side owns its own nonce counter and the two
    can never collide.
    """
    okm = _derive(shared_secret, transcript, TRAFFIC_KEY_INFO, KEY_SIZE * 2)
    return okm[:KEY_SIZE], okm[KEY_SIZE:]


def derive_session_code(transcript: bytes, shared_secret: bytes) -> str:
    """A six-digit short authentication string for this session.

    Both peers display it after connecting. If the codes match over an independent
    channel, no machine in the middle relayed the handshake.
    """
    raw = _derive(shared_secret, transcript, SAS_INFO, 4)
    return f"{int.from_bytes(raw, 'big') % 1_000_000:06d}"


def verify_signature(public_key_bytes: bytes, signature: bytes, message: bytes) -> None:
    """Raise :class:`CryptoError` unless ``signature`` is valid."""
    try:
        key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
    except ValueError as exc:
        raise CryptoError("peer sent a malformed identity key") from exc
    try:
        key.verify(signature, message)
    except InvalidSignature as exc:
        raise CryptoError("handshake signature is invalid -- possible impersonation") from exc


@dataclass(slots=True)
class EphemeralKeyPair:
    """A single-session X25519 key pair."""

    private_key: X25519PrivateKey

    @property
    def public_bytes(self) -> bytes:
        return _raw_public_bytes(self.private_key.public_key())

    def exchange(self, peer_public_bytes: bytes) -> bytes:
        try:
            peer = X25519PublicKey.from_public_bytes(peer_public_bytes)
        except ValueError as exc:
            raise CryptoError("peer sent a malformed ephemeral key") from exc
        return self.private_key.exchange(peer)

    @classmethod
    def generate(cls) -> EphemeralKeyPair:
        return cls(X25519PrivateKey.generate())


def new_nonce() -> bytes:
    return secrets.token_bytes(NONCE_SIZE)


class SecureChannel:
    """The record layer: AES-256-GCM under a strictly increasing counter.

    Each direction has its own key and its own counter, and the receiver rejects any
    sequence number it has already seen. That makes replaying a captured record --
    trivial against v1, which had no sequencing at all -- fail closed.
    """

    __slots__ = ("_recv_key", "_recv_seq", "_send_key", "_send_seq", "_session_id")

    def __init__(self, send_key: bytes, recv_key: bytes, session_id: bytes) -> None:
        if len(send_key) != KEY_SIZE or len(recv_key) != KEY_SIZE:
            raise CryptoError("traffic keys must be 32 bytes")
        self._send_key = AESGCM(send_key)
        self._recv_key = AESGCM(recv_key)
        self._send_seq = 0
        self._recv_seq = -1
        self._session_id = session_id

    @staticmethod
    def _nonce(sequence: int) -> bytes:
        return sequence.to_bytes(GCM_NONCE_SIZE, "big")

    def seal(self, plaintext: str) -> tuple[int, str]:
        """Encrypt one message, returning its sequence number and base64 ciphertext."""
        if self._send_seq > MAX_SEQUENCE:
            raise CryptoError("sequence space exhausted; renegotiate the session")
        sequence = self._send_seq
        self._send_seq += 1
        ciphertext = self._send_key.encrypt(
            self._nonce(sequence), plaintext.encode("utf-8"), self._session_id
        )
        return sequence, b64e(ciphertext)

    def open(self, sequence: int, ciphertext_b64: str) -> str:
        """Decrypt one message, enforcing that sequence numbers only move forward."""
        if not isinstance(sequence, int) or isinstance(sequence, bool):
            raise CryptoError("sequence number must be an integer")
        if sequence <= self._recv_seq:
            raise CryptoError(f"replayed or out-of-order record (sequence {sequence})")
        if sequence > MAX_SEQUENCE:
            raise CryptoError("sequence number out of range")
        ciphertext = b64d(ciphertext_b64)
        try:
            plaintext = self._recv_key.decrypt(self._nonce(sequence), ciphertext, self._session_id)
        except InvalidTag as exc:
            raise CryptoError("record failed authentication -- wrong key or tampered data") from exc
        self._recv_seq = sequence
        try:
            return plaintext.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CryptoError("decrypted record is not valid UTF-8") from exc
