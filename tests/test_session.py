"""Handshake and session tests over real loopback TCP connections."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from dataclasses import dataclass

import pytest

from p2pchat.crypto import CryptoError, EphemeralKeyPair, Identity, SecureChannel, b64e, new_nonce
from p2pchat.protocol import MessageType, ProtocolError, encode_frame, read_frame, write_frame
from p2pchat.session import (
    CloseHandler,
    MessageHandler,
    PeerCredentials,
    Session,
    accept_handshake,
    initiate_handshake,
)

TIMEOUT = 5.0


@dataclass
class Endpoint:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    channel: SecureChannel
    credentials: PeerCredentials


@contextlib.asynccontextmanager
async def connected_pair(
    initiator: Identity | None = None,
    responder: Identity | None = None,
) -> AsyncIterator[tuple[Endpoint, Endpoint]]:
    """Complete a handshake over loopback and yield both ends.

    This has to be a context manager rather than a plain coroutine: since Python
    3.12.1 ``Server.wait_closed()`` blocks until every accepted connection is closed,
    so the sockets must be torn down before the server is awaited.
    """
    initiator = initiator or Identity.generate()
    responder = responder or Identity.generate()
    server_ready: asyncio.Future[Endpoint] = asyncio.get_running_loop().create_future()

    async def on_connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            channel, credentials = await accept_handshake(
                reader, writer, identity=responder, username="bob", timeout=TIMEOUT
            )
        except BaseException as exc:  # surface handshake failures to the test
            if not server_ready.done():
                server_ready.set_exception(exc)
            return
        server_ready.set_result(Endpoint(reader, writer, channel, credentials))

    server = await asyncio.start_server(on_connect, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    client: Endpoint | None = None
    server_end: Endpoint | None = None
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        channel, credentials = await initiate_handshake(
            reader, writer, identity=initiator, username="alice", timeout=TIMEOUT
        )
        client = Endpoint(reader, writer, channel, credentials)
        server_end = await asyncio.wait_for(server_ready, TIMEOUT)
        yield client, server_end
    finally:
        for endpoint in (client, server_end):
            if endpoint is not None:
                with contextlib.suppress(Exception):
                    endpoint.writer.close()
                    await endpoint.writer.wait_closed()
        server.close()
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(server.wait_closed(), TIMEOUT)


@contextlib.asynccontextmanager
async def failing_responder(
    username: str = "bob",
) -> AsyncIterator[tuple[int, asyncio.Future[BaseException]]]:
    """A server whose handshake is expected to fail; yields its port and the error."""
    responder = Identity.generate()
    failure: asyncio.Future[BaseException] = asyncio.get_running_loop().create_future()

    async def on_connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await accept_handshake(
                reader, writer, identity=responder, username=username, timeout=TIMEOUT
            )
        except BaseException as exc:
            if not failure.done():
                failure.set_result(exc)
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()

    server = await asyncio.start_server(on_connect, host="127.0.0.1", port=0)
    try:
        yield server.sockets[0].getsockname()[1], failure
    finally:
        server.close()
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(server.wait_closed(), TIMEOUT)


def spawn(
    endpoint: Endpoint,
    on_message: MessageHandler | None = None,
    on_close: CloseHandler | None = None,
) -> Session:
    """Wrap an endpoint in a running Session."""

    async def ignore(*_: object) -> None:
        return None

    session = Session(
        endpoint.reader, endpoint.writer, endpoint.channel, endpoint.credentials, "127.0.0.1"
    )
    session.start(on_message or ignore, on_close or ignore)
    return session


# ------------------------------------------------------------------ handshake


async def test_handshake_agrees_on_keys_and_identities() -> None:
    alice_id, bob_id = Identity.generate(), Identity.generate()
    async with connected_pair(alice_id, bob_id) as (client, server):
        assert client.credentials.username == "bob"
        assert server.credentials.username == "alice"
        assert client.credentials.identity_key == bob_id.public_bytes
        assert server.credentials.identity_key == alice_id.public_bytes
        assert client.credentials.fingerprint == bob_id.fingerprint
        assert server.credentials.fingerprint == alice_id.fingerprint


async def test_both_sides_derive_the_same_session_code() -> None:
    """If these ever differ, out-of-band verification is meaningless."""
    async with connected_pair() as (client, server):
        assert client.credentials.session_code == server.credentials.session_code
        assert len(client.credentials.session_code) == 6


async def test_channels_interoperate_in_both_directions() -> None:
    async with connected_pair() as (client, server):
        seq, blob = client.channel.seal("merhaba")
        assert server.channel.open(seq, blob) == "merhaba"
        seq, blob = server.channel.seal("selam")
        assert client.channel.open(seq, blob) == "selam"


async def test_each_handshake_produces_fresh_keys() -> None:
    """Forward secrecy: the same identities must not reuse session keys."""
    alice, bob = Identity.generate(), Identity.generate()
    async with (
        connected_pair(alice, bob) as (first_client, _),
        connected_pair(alice, bob) as (second_client, second_server),
    ):
        assert first_client.credentials.session_code != second_client.credentials.session_code
        seq, blob = first_client.channel.seal("from session one")
        with pytest.raises(CryptoError):
            second_server.channel.open(seq, blob)


async def test_responder_rejects_a_forged_final_signature() -> None:
    """An initiator that cannot sign the transcript must not complete the handshake."""
    impostor = Identity.generate()
    async with failing_responder() as (port, failure):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        ephemeral = EphemeralKeyPair.generate()
        await write_frame(
            writer,
            {
                "type": MessageType.HELLO,
                "v": 1,
                "username": "mallory",
                "identity": b64e(Identity.generate().public_bytes),  # claims one key...
                "ephemeral": b64e(ephemeral.public_bytes),
                "nonce": b64e(new_nonce()),
            },
        )
        await read_frame(reader)
        # ...but signs with another, which it actually holds.
        await write_frame(
            writer,
            {"type": MessageType.HELLO_FIN, "signature": b64e(impostor.sign(b"\x00" * 32))},
        )
        exc = await asyncio.wait_for(failure, TIMEOUT)
        assert isinstance(exc, CryptoError)
        assert "impersonation" in str(exc)
        writer.close()


async def test_wrong_first_message_is_rejected() -> None:
    async with failing_responder() as (port, failure):
        _, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(encode_frame({"type": MessageType.CHAT, "seq": 0, "body": "AAAA"}))
        await writer.drain()
        exc = await asyncio.wait_for(failure, TIMEOUT)
        assert isinstance(exc, ProtocolError)
        writer.close()


async def test_truncated_identity_is_rejected() -> None:
    async with failing_responder() as (port, failure):
        _, writer = await asyncio.open_connection("127.0.0.1", port)
        await write_frame(
            writer,
            {
                "type": MessageType.HELLO,
                "v": 1,
                "username": "mallory",
                "identity": b64e(b"way too short"),
                "ephemeral": b64e(EphemeralKeyPair.generate().public_bytes),
                "nonce": b64e(new_nonce()),
            },
        )
        exc = await asyncio.wait_for(failure, TIMEOUT)
        assert isinstance(exc, CryptoError)
        writer.close()


async def test_handshake_times_out_on_a_silent_peer() -> None:
    """A peer that connects and says nothing must not hold a slot open forever."""
    accepted: list[asyncio.StreamWriter] = []

    async def stay_silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # Hold the connection open without ever answering, then wait to be torn down.
        accepted.append(writer)
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.sleep(TIMEOUT * 2)

    server = await asyncio.start_server(stay_silent, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        with pytest.raises(asyncio.TimeoutError):
            await initiate_handshake(
                reader, writer, identity=Identity.generate(), username="alice", timeout=0.2
            )
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
    finally:
        for accepted_writer in accepted:
            with contextlib.suppress(Exception):
                accepted_writer.close()
        server.close()
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(server.wait_closed(), 1.0)


# -------------------------------------------------------------------- session


async def test_session_delivers_messages_to_the_callback() -> None:
    received: list[str] = []
    closed = asyncio.Event()

    async with connected_pair() as (client, server):

        async def on_message(_: Session, text: str) -> None:
            received.append(text)

        async def on_close(_: Session) -> None:
            closed.set()

        server_session = spawn(server, on_message, on_close)
        client_session = spawn(client)

        await client_session.send("first")
        await client_session.send("second")
        await asyncio.sleep(0.1)
        assert received == ["first", "second"]

        await client_session.close()
        await asyncio.wait_for(closed.wait(), TIMEOUT)
        assert server_session.closed


async def test_concurrent_sends_do_not_interleave_frames() -> None:
    """Without the send lock, two coroutines could splice frames together."""
    received: list[str] = []

    async with connected_pair() as (client, server):

        async def on_message(_: Session, text: str) -> None:
            received.append(text)

        spawn(server, on_message)
        client_session = spawn(client)

        await asyncio.gather(*(client_session.send(f"message-{i}") for i in range(25)))
        await asyncio.sleep(0.2)
        assert received == [f"message-{i}" for i in range(25)]

        await client_session.close()


async def test_long_message_survives_the_round_trip() -> None:
    """Far past v1's 2048-byte recv, and split across many TCP segments."""
    received: list[str] = []

    async with connected_pair() as (client, server):

        async def on_message(_: Session, text: str) -> None:
            received.append(text)

        spawn(server, on_message)
        client_session = spawn(client)

        payload = "uzun mesaj ş " * 4000
        await client_session.send(payload)
        await asyncio.sleep(0.3)
        assert received == [payload]

        await client_session.close()


async def test_session_survives_a_peer_disappearing() -> None:
    closed = asyncio.Event()

    async with connected_pair() as (client, server):

        async def on_close(_: Session) -> None:
            closed.set()

        server_session = spawn(server, None, on_close)
        spawn(client)

        # Yank the socket without a BYE, the way a crashed peer would.
        client.writer.close()
        await asyncio.wait_for(closed.wait(), TIMEOUT)
        assert server_session.closed
