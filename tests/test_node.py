"""End-to-end tests: two real nodes talking to each other over loopback."""

from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from p2pchat.config import Config
from p2pchat.node import ChatNode
from p2pchat.peers import Peer
from p2pchat.session import Session
from p2pchat.trust import TrustResult, TrustVerdict

TIMEOUT = 5.0


def _free_port(kind: int) -> int:
    """Bind to port 0 and let the OS pick, then hand the number back."""
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def allocate_ports() -> tuple[int, int]:
    """A free TCP port and a free UDP port.

    Hard-coded port numbers fail whenever something else on the machine happens to
    hold one -- a flake that never appears on a laptop and shows up on CI.
    """
    return _free_port(socket.SOCK_STREAM), _free_port(socket.SOCK_DGRAM)


class RecordingEvents:
    """Captures everything the node reports so tests can assert on it."""

    def __init__(self) -> None:
        self.messages: list[tuple[str, str]] = []
        self.opened: list[tuple[str, TrustVerdict, bool]] = []
        self.closed: list[str] = []
        self.notices: list[str] = []
        self.arrived = asyncio.Event()

    def peer_joined(self, peer: Peer) -> None: ...
    def peer_left(self, peer: Peer) -> None: ...

    def session_opened(self, session: Session, trust: TrustResult, incoming: bool) -> None:
        self.opened.append((session.username, trust.verdict, incoming))

    def session_closed(self, session: Session) -> None:
        self.closed.append(session.username)

    def message_received(self, session: Session, text: str) -> None:
        self.messages.append((session.username, text))
        self.arrived.set()

    def notice(self, text: str) -> None:
        self.notices.append(text)

    async def wait_for_message(self) -> None:
        await asyncio.wait_for(self.arrived.wait(), TIMEOUT)
        self.arrived.clear()


def make_config(tmp_path: Path, username: str, chat_port: int, discovery_port: int) -> Config:
    config = Config()
    config.username = username
    config.chat_port = chat_port
    config.discovery_port = discovery_port
    config.state_dir = tmp_path / username
    config.handshake_timeout = 3.0
    return config


@contextlib.asynccontextmanager
async def running(config: Config, events: RecordingEvents) -> AsyncIterator[ChatNode]:
    node = ChatNode(config, events=events)
    await node.start()
    try:
        yield node
    finally:
        await node.stop()


def introduce(node: ChatNode, other: ChatNode) -> None:
    """Seed the registry directly instead of waiting for a UDP broadcast."""
    node.registry.observe("127.0.0.1", other.config.username, other.config.chat_port)


@pytest.fixture
def ports() -> tuple[int, int, int, int]:
    a_chat, a_disc = allocate_ports()
    b_chat, b_disc = allocate_ports()
    return a_chat, a_disc, b_chat, b_disc


async def test_two_nodes_exchange_messages_both_ways(
    tmp_path: Path, ports: tuple[int, int, int, int]
) -> None:
    a_chat, a_disc, b_chat, b_disc = ports
    alice_events, bob_events = RecordingEvents(), RecordingEvents()
    alice_config = make_config(tmp_path, "alice", a_chat, a_disc)
    bob_config = make_config(tmp_path, "bob", b_chat, b_disc)

    async with running(alice_config, alice_events) as alice, running(bob_config, bob_events) as bob:
        introduce(alice, bob)

        await alice.send("bob", "merhaba bob")
        await bob_events.wait_for_message()
        assert bob_events.messages == [("alice", "merhaba bob")]

        # Bob replies on the session Alice opened -- no second connection.
        session = next(iter(bob.sessions.values()))
        await session.send("selam alice")
        await alice_events.wait_for_message()
        assert alice_events.messages == [("bob", "selam alice")]


async def test_session_is_reused_for_subsequent_messages(
    tmp_path: Path, ports: tuple[int, int, int, int]
) -> None:
    """Messages after the first must not trigger another connection or handshake."""
    a_chat, a_disc, b_chat, b_disc = ports
    alice_events, bob_events = RecordingEvents(), RecordingEvents()

    async with (
        running(make_config(tmp_path, "alice", a_chat, a_disc), alice_events) as alice,
        running(make_config(tmp_path, "bob", b_chat, b_disc), bob_events) as bob,
    ):
        introduce(alice, bob)
        for i in range(5):
            await alice.send("bob", f"message {i}")
            await bob_events.wait_for_message()

        assert len(alice.sessions) == 1
        assert len(bob.sessions) == 1
        assert len(bob_events.opened) == 1
        assert [text for _, text in bob_events.messages] == [f"message {i}" for i in range(5)]


async def test_first_contact_then_known(tmp_path: Path, ports: tuple[int, int, int, int]) -> None:
    a_chat, a_disc, b_chat, b_disc = ports
    alice_config = make_config(tmp_path, "alice", a_chat, a_disc)
    bob_config = make_config(tmp_path, "bob", b_chat, b_disc)

    events_a, events_b = RecordingEvents(), RecordingEvents()
    async with running(alice_config, events_a) as alice, running(bob_config, events_b) as bob:
        introduce(alice, bob)
        await alice.send("bob", "first")
        await events_b.wait_for_message()
    assert events_a.opened[0][1] is TrustVerdict.NEW

    # Restart both: identities are persisted, so the peer must now be recognised.
    events_a2, events_b2 = RecordingEvents(), RecordingEvents()
    async with running(alice_config, events_a2) as alice, running(bob_config, events_b2) as bob:
        introduce(alice, bob)
        await alice.send("bob", "again")
        await events_b2.wait_for_message()
    assert events_a2.opened[0][1] is TrustVerdict.KNOWN


async def test_impersonating_a_known_username_is_flagged(
    tmp_path: Path, ports: tuple[int, int, int, int]
) -> None:
    """A different machine claiming a known name must trip the trust store."""
    a_chat, a_disc, b_chat, b_disc = ports
    m_chat, m_disc = allocate_ports()
    alice_config = make_config(tmp_path, "alice", a_chat, a_disc)

    events_a, events_b = RecordingEvents(), RecordingEvents()
    async with (
        running(alice_config, events_a) as alice,
        running(make_config(tmp_path, "bob", b_chat, b_disc), events_b) as bob,
    ):
        introduce(alice, bob)
        await alice.send("bob", "hello real bob")
        await events_b.wait_for_message()
    assert events_a.opened[0][1] is TrustVerdict.NEW

    # Mallory has a fresh state dir, so a different identity key, but the same name.
    mallory_config = make_config(tmp_path / "evil", "bob", m_chat, m_disc)
    events_a2, events_m = RecordingEvents(), RecordingEvents()
    async with (
        running(alice_config, events_a2) as alice,
        running(mallory_config, events_m) as mallory,
    ):
        introduce(alice, mallory)
        await alice.send("bob", "hello?")
        await events_m.wait_for_message()

    assert events_a2.opened[0][1] is TrustVerdict.CHANGED


async def test_listener_survives_a_stalled_connection(
    tmp_path: Path, ports: tuple[int, int, int, int]
) -> None:
    """A client that connects and never speaks must not block anyone else.

    This is the failure mode of handling connections inline in the accept loop."""
    a_chat, a_disc, b_chat, b_disc = ports
    alice_events, bob_events = RecordingEvents(), RecordingEvents()

    async with (
        running(make_config(tmp_path, "alice", a_chat, a_disc), alice_events) as alice,
        running(make_config(tmp_path, "bob", b_chat, b_disc), bob_events) as bob,
    ):
        # Connect and say nothing at all.
        stalled_reader, stalled_writer = await asyncio.open_connection("127.0.0.1", b_chat)

        introduce(alice, bob)
        await asyncio.wait_for(alice.send("bob", "still working"), TIMEOUT)
        await bob_events.wait_for_message()
        assert bob_events.messages == [("alice", "still working")]

        stalled_writer.close()
        with contextlib.suppress(Exception):
            await stalled_writer.wait_closed()
        del stalled_reader


async def test_garbage_connection_is_rejected_without_killing_the_node(
    tmp_path: Path, ports: tuple[int, int, int, int]
) -> None:
    a_chat, a_disc, b_chat, b_disc = ports
    alice_events, bob_events = RecordingEvents(), RecordingEvents()

    async with (
        running(make_config(tmp_path, "alice", a_chat, a_disc), alice_events) as alice,
        running(make_config(tmp_path, "bob", b_chat, b_disc), bob_events) as bob,
    ):
        _, writer = await asyncio.open_connection("127.0.0.1", b_chat)
        writer.write(b"\x00\x00\x00\x10" + b"absolute garbage")
        await writer.drain()
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

        await asyncio.sleep(0.1)
        introduce(alice, bob)
        await alice.send("bob", "unaffected")
        await bob_events.wait_for_message()
        assert bob_events.messages == [("alice", "unaffected")]
        assert any("Rejected" in n for n in bob_events.notices)


async def test_one_node_holds_sessions_with_two_peers_on_the_same_host(
    tmp_path: Path, ports: tuple[int, int, int, int]
) -> None:
    """Sessions are keyed by proven identity, so a shared address is not a collision."""
    a_chat, a_disc, b_chat, b_disc = ports
    c_chat, c_disc = allocate_ports()
    events_a, events_b, events_c = RecordingEvents(), RecordingEvents(), RecordingEvents()

    async with (
        running(make_config(tmp_path, "alice", a_chat, a_disc), events_a) as alice,
        running(make_config(tmp_path, "bob", b_chat, b_disc), events_b) as bob,
        running(make_config(tmp_path, "carol", c_chat, c_disc), events_c) as carol,
    ):
        introduce(alice, bob)
        introduce(alice, carol)
        assert len(alice.registry) == 2

        await alice.send("bob", "merhaba bob")
        await events_b.wait_for_message()
        await alice.send("carol", "merhaba carol")
        await events_c.wait_for_message()

        # Both peers live at 127.0.0.1; neither may evict the other.
        assert len(alice.sessions) == 2
        assert events_b.messages == [("alice", "merhaba bob")]
        assert events_c.messages == [("alice", "merhaba carol")]

        fingerprints = {s.credentials.fingerprint for s in alice.sessions.values()}
        assert fingerprints == set(alice.sessions)
        assert len(fingerprints) == 2


async def test_bare_address_is_rejected_when_it_is_ambiguous(
    tmp_path: Path, ports: tuple[int, int, int, int]
) -> None:
    a_chat, a_disc, _, _ = ports
    async with running(make_config(tmp_path, "alice", a_chat, a_disc), RecordingEvents()) as alice:
        alice.registry.observe("10.0.0.1", "bob", 6001)
        alice.registry.observe("10.0.0.1", "carol", 7001)

        with pytest.raises(LookupError, match="announcing from"):
            await alice.connect("10.0.0.1")

        # Naming the port resolves it -- the connection then fails on its own terms.
        assert alice.resolve("10.0.0.1:7001") is not None


async def test_connecting_to_an_unknown_user_fails_clearly(
    tmp_path: Path, ports: tuple[int, int, int, int]
) -> None:
    a_chat, a_disc, _, _ = ports
    async with running(make_config(tmp_path, "alice", a_chat, a_disc), RecordingEvents()) as alice:
        with pytest.raises(LookupError, match="has been discovered"):
            await alice.connect("nobody")


async def test_ambiguous_username_is_reported(
    tmp_path: Path, ports: tuple[int, int, int, int]
) -> None:
    a_chat, a_disc, _, _ = ports
    async with running(make_config(tmp_path, "alice", a_chat, a_disc), RecordingEvents()) as alice:
        alice.registry.observe("10.0.0.1", "bob", 6001)
        alice.registry.observe("10.0.0.2", "bob", 6001)
        with pytest.raises(LookupError, match="claim the name"):
            await alice.connect("bob")


async def test_history_is_written_only_when_enabled(
    tmp_path: Path, ports: tuple[int, int, int, int]
) -> None:
    a_chat, a_disc, b_chat, b_disc = ports
    alice_config = make_config(tmp_path, "alice", a_chat, a_disc)
    alice_config.save_history = True
    bob_config = make_config(tmp_path, "bob", b_chat, b_disc)

    events_a, events_b = RecordingEvents(), RecordingEvents()
    async with running(alice_config, events_a) as alice, running(bob_config, events_b) as bob:
        introduce(alice, bob)
        await alice.send("bob", "kaydedilsin")
        await events_b.wait_for_message()

    assert list(alice_config.history_dir.glob("*.jsonl"))
    assert not bob_config.history_dir.exists()
