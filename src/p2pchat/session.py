"""Handshake and long-lived encrypted sessions.

A v1 "chat" was one TCP connection carrying exactly one message: connect, send,
close. There was no session, so every message paid for a fresh key exchange and
nothing ever arrived unprompted -- you could not receive a reply while sitting at the
command prompt.

Here a connection is opened once, authenticated once, and then carries messages in
both directions until either side hangs up. Each session owns a background task that
reads frames as they arrive and hands decrypted text to a callback.

The handshake is three messages::

    initiator                                        responder
        |  HELLO      id_a, eph_a, nonce_a, username     |
        | ---------------------------------------------> |
        |  HELLO_ACK  id_b, eph_b, nonce_b, sig_b         |
        | <--------------------------------------------- |
        |  HELLO_FIN  sig_a                               |
        | ---------------------------------------------> |

where ``sig_x`` is an Ed25519 signature over the transcript hash covering both
identities, both ephemeral keys and both nonces.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from . import PROTOCOL_VERSION
from .crypto import (
    CryptoError,
    EphemeralKeyPair,
    Identity,
    SecureChannel,
    b64d,
    b64e,
    build_transcript,
    derive_session_code,
    derive_traffic_keys,
    format_fingerprint,
    new_nonce,
    verify_signature,
)
from .protocol import (
    MessageType,
    ProtocolError,
    message_type,
    read_frame,
    require_str,
    write_frame,
)

log = logging.getLogger(__name__)

ED25519_KEY_SIZE = 32
X25519_KEY_SIZE = 32
ED25519_SIGNATURE_SIZE = 64
NONCE_SIZE = 32
MAX_USERNAME = 64

MessageHandler = Callable[["Session", str], Awaitable[None]]
CloseHandler = Callable[["Session"], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class PeerCredentials:
    """What the handshake proved about the party on the other end."""

    username: str
    identity_key: bytes
    fingerprint: str
    #: Six digits both sides can compare out of band to rule out a man in the middle.
    session_code: str


def _clean_username(raw: str) -> str:
    name = raw.strip()[:MAX_USERNAME]
    if not name:
        raise ProtocolError("peer announced an empty username")
    return name


async def initiate_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    identity: Identity,
    username: str,
    timeout: float,
) -> tuple[SecureChannel, PeerCredentials]:
    """Run the initiator half of the handshake."""
    ephemeral = EphemeralKeyPair.generate()
    nonce = new_nonce()

    async with asyncio.timeout(timeout):
        await write_frame(
            writer,
            {
                "type": MessageType.HELLO,
                "v": PROTOCOL_VERSION,
                "username": username,
                "identity": b64e(identity.public_bytes),
                "ephemeral": b64e(ephemeral.public_bytes),
                "nonce": b64e(nonce),
            },
        )

        ack = await read_frame(reader)
        if message_type(ack) is not MessageType.HELLO_ACK:
            raise ProtocolError(f"expected hello_ack, got {ack.get('type')!r}")

        peer_username = _clean_username(require_str(ack, "username"))
        peer_identity = b64d(require_str(ack, "identity"), expect=ED25519_KEY_SIZE)
        peer_ephemeral = b64d(require_str(ack, "ephemeral"), expect=X25519_KEY_SIZE)
        peer_nonce = b64d(require_str(ack, "nonce"), expect=NONCE_SIZE)
        peer_signature = b64d(require_str(ack, "signature"), expect=ED25519_SIGNATURE_SIZE)

        transcript = build_transcript(
            initiator_identity=identity.public_bytes,
            initiator_ephemeral=ephemeral.public_bytes,
            initiator_nonce=nonce,
            responder_identity=peer_identity,
            responder_ephemeral=peer_ephemeral,
            responder_nonce=peer_nonce,
        )
        verify_signature(peer_identity, peer_signature, transcript)

        await write_frame(
            writer,
            {"type": MessageType.HELLO_FIN, "signature": b64e(identity.sign(transcript))},
        )

    shared = ephemeral.exchange(peer_ephemeral)
    to_responder, to_initiator = derive_traffic_keys(shared, transcript)
    channel = SecureChannel(send_key=to_responder, recv_key=to_initiator, session_id=transcript)
    credentials = PeerCredentials(
        username=peer_username,
        identity_key=peer_identity,
        fingerprint=format_fingerprint(peer_identity),
        session_code=derive_session_code(transcript, shared),
    )
    return channel, credentials


async def accept_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    identity: Identity,
    username: str,
    timeout: float,
) -> tuple[SecureChannel, PeerCredentials]:
    """Run the responder half of the handshake."""
    ephemeral = EphemeralKeyPair.generate()
    nonce = new_nonce()

    async with asyncio.timeout(timeout):
        hello = await read_frame(reader)
        if message_type(hello) is not MessageType.HELLO:
            raise ProtocolError(f"expected hello, got {hello.get('type')!r}")
        if hello.get("v") != PROTOCOL_VERSION:
            raise ProtocolError(f"unsupported protocol version {hello.get('v')!r}")

        peer_username = _clean_username(require_str(hello, "username"))
        peer_identity = b64d(require_str(hello, "identity"), expect=ED25519_KEY_SIZE)
        peer_ephemeral = b64d(require_str(hello, "ephemeral"), expect=X25519_KEY_SIZE)
        peer_nonce = b64d(require_str(hello, "nonce"), expect=NONCE_SIZE)

        transcript = build_transcript(
            initiator_identity=peer_identity,
            initiator_ephemeral=peer_ephemeral,
            initiator_nonce=peer_nonce,
            responder_identity=identity.public_bytes,
            responder_ephemeral=ephemeral.public_bytes,
            responder_nonce=nonce,
        )

        await write_frame(
            writer,
            {
                "type": MessageType.HELLO_ACK,
                "v": PROTOCOL_VERSION,
                "username": username,
                "identity": b64e(identity.public_bytes),
                "ephemeral": b64e(ephemeral.public_bytes),
                "nonce": b64e(nonce),
                "signature": b64e(identity.sign(transcript)),
            },
        )

        fin = await read_frame(reader)
        if message_type(fin) is not MessageType.HELLO_FIN:
            raise ProtocolError(f"expected hello_fin, got {fin.get('type')!r}")
        peer_signature = b64d(require_str(fin, "signature"), expect=ED25519_SIGNATURE_SIZE)
        verify_signature(peer_identity, peer_signature, transcript)

    shared = ephemeral.exchange(peer_ephemeral)
    to_responder, to_initiator = derive_traffic_keys(shared, transcript)
    channel = SecureChannel(send_key=to_initiator, recv_key=to_responder, session_id=transcript)
    credentials = PeerCredentials(
        username=peer_username,
        identity_key=peer_identity,
        fingerprint=format_fingerprint(peer_identity),
        session_code=derive_session_code(transcript, shared),
    )
    return channel, credentials


class Session:
    """An authenticated, encrypted, bidirectional connection to one peer."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        channel: SecureChannel,
        credentials: PeerCredentials,
        address: str,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._channel = channel
        self.credentials = credentials
        self.address = address
        self._task: asyncio.Task[None] | None = None
        # Serialises writes: two coroutines calling send() concurrently would
        # otherwise interleave their frames on the wire.
        self._send_lock = asyncio.Lock()
        self._closed = False

    @property
    def username(self) -> str:
        return self.credentials.username

    @property
    def closed(self) -> bool:
        return self._closed

    def start(self, on_message: MessageHandler, on_close: CloseHandler) -> None:
        """Begin reading incoming messages in the background."""
        self._task = asyncio.create_task(
            self._receive_loop(on_message, on_close), name=f"p2pchat-session-{self.address}"
        )

    async def send(self, text: str) -> None:
        if self._closed:
            raise ConnectionError("session is closed")
        async with self._send_lock:
            sequence, ciphertext = self._channel.seal(text)
            await write_frame(
                self._writer, {"type": MessageType.CHAT, "seq": sequence, "body": ciphertext}
            )

    async def _receive_loop(self, on_message: MessageHandler, on_close: CloseHandler) -> None:
        try:
            while True:
                frame = await read_frame(self._reader)
                kind = message_type(frame)

                if kind is MessageType.CHAT:
                    sequence = frame.get("seq")
                    if not isinstance(sequence, int) or isinstance(sequence, bool):
                        raise ProtocolError("chat frame has a non-integer sequence number")
                    text = self._channel.open(sequence, require_str(frame, "body"))
                    await on_message(self, text)

                elif kind is MessageType.BYE:
                    log.debug("%s closed the session", self.username)
                    break

                else:
                    raise ProtocolError(f"unexpected {kind} on an established session")

        except (asyncio.IncompleteReadError, ConnectionResetError):
            log.debug("connection to %s dropped", self.address)
        except (ProtocolError, CryptoError) as exc:
            # Do not keep talking to a peer that is sending garbage or forged records.
            log.warning("dropping session with %s: %s", self.username, exc)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("unexpected failure in session with %s", self.address)
        finally:
            await self._teardown()
            await on_close(self)

    async def _teardown(self) -> None:
        if self._closed:
            return
        self._closed = True
        with contextlib.suppress(OSError, ConnectionError):
            self._writer.close()
            await self._writer.wait_closed()

    async def close(self, *, notify: bool = True) -> None:
        """Close the session, optionally telling the peer first."""
        if self._closed:
            return
        if notify:
            with contextlib.suppress(OSError, ConnectionError, asyncio.TimeoutError):
                async with asyncio.timeout(2):
                    async with self._send_lock:
                        await write_frame(self._writer, {"type": MessageType.BYE})
        await self._teardown()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
