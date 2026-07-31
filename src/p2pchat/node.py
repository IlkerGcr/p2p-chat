"""The application core: discovery, listener and sessions wired together.

Everything runs on one asyncio event loop. v1 spread the same work across four
threads sharing a text file, which is where its races came from; here concurrency is
cooperative and all mutable state is owned by the loop.

The node knows nothing about how things are displayed. It reports what happens
through :class:`NodeEvents`, which the CLI implements.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Protocol

from .config import Config
from .crypto import CryptoError, Identity
from .discovery import DiscoveryService
from .history import HistoryStore
from .peers import Peer, PeerRegistry
from .protocol import ProtocolError
from .session import PeerCredentials, Session, accept_handshake, initiate_handshake
from .trust import TrustResult, TrustStore

log = logging.getLogger(__name__)


class NodeEvents(Protocol):
    """Callbacks the node uses to report activity. All are called from the loop."""

    def peer_joined(self, peer: Peer) -> None: ...
    def peer_left(self, peer: Peer) -> None: ...
    def session_opened(self, session: Session, trust: TrustResult, incoming: bool) -> None: ...
    def session_closed(self, session: Session) -> None: ...
    def message_received(self, session: Session, text: str) -> None: ...
    def notice(self, text: str) -> None: ...


class NullEvents:
    """No-op implementation, useful in tests."""

    def peer_joined(self, peer: Peer) -> None: ...
    def peer_left(self, peer: Peer) -> None: ...
    def session_opened(self, session: Session, trust: TrustResult, incoming: bool) -> None: ...
    def session_closed(self, session: Session) -> None: ...
    def message_received(self, session: Session, text: str) -> None: ...
    def notice(self, text: str) -> None: ...


class ChatNode:
    """One running peer: announces itself, accepts connections, holds sessions."""

    def __init__(self, config: Config, events: NodeEvents | None = None) -> None:
        self.config = config
        self.events: NodeEvents = events or NullEvents()
        self.registry = PeerRegistry(away_after=config.away_after, forget_after=config.forget_after)
        config.ensure_state_dir()
        self.identity = Identity.load_or_create(config.identity_path)
        self.trust = TrustStore.load(config.state_dir / "known_peers.json")
        self.history = HistoryStore(config.history_dir, enabled=config.save_history)
        self.sessions: dict[str, Session] = {}

        self._discovery = DiscoveryService(
            config,
            self.registry,
            fingerprint=self.identity.fingerprint,
            on_join=self.events.peer_joined,
            on_leave=self.events.peer_left,
        )
        self._server: asyncio.Server | None = None

    @property
    def fingerprint(self) -> str:
        return self.identity.fingerprint

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_incoming, host="", port=self.config.chat_port
        )
        await self._discovery.start()
        log.info("listening on tcp/%d as %s", self.config.chat_port, self.config.username)

    async def stop(self) -> None:
        await self._discovery.stop()

        # Order matters. Server.wait_closed() does not return until every accepted
        # connection is gone, so the sessions have to be torn down first or shutdown
        # deadlocks. Copy the values first: closing a session mutates self.sessions
        # through the close callback.
        for session in list(self.sessions.values()):
            await session.close()
        self.sessions.clear()

        if self._server is not None:
            self._server.close()
            # A peer still mid-handshake also keeps the server open. That resolves
            # within handshake_timeout, but never let shutdown hang on it.
            with contextlib.suppress(asyncio.TimeoutError):
                async with asyncio.timeout(self.config.handshake_timeout + 1.0):
                    await self._server.wait_closed()
            self._server = None

    # ---------------------------------------------------------------- inbound

    async def _handle_incoming(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peername = writer.get_extra_info("peername")
        address = str(peername[0]) if peername else "unknown"
        try:
            channel, credentials = await accept_handshake(
                reader,
                writer,
                identity=self.identity,
                username=self.config.username,
                timeout=self.config.handshake_timeout,
            )
        except (TimeoutError, ProtocolError, CryptoError, OSError) as exc:
            # One bad connection must never take down the listener. v1 called its
            # handler inline in the accept loop, so a single stalled peer froze
            # everything; here each connection is its own task by construction.
            log.warning("rejected connection from %s: %s", address, exc)
            self.events.notice(f"Rejected a connection from {address}: {exc}")
            with contextlib.suppress(OSError, ConnectionError):
                writer.close()
                await writer.wait_closed()
            return
        except asyncio.IncompleteReadError:
            with contextlib.suppress(OSError, ConnectionError):
                writer.close()
                await writer.wait_closed()
            return

        session = Session(reader, writer, channel, credentials, address)
        await self._register(session, incoming=True)

    # --------------------------------------------------------------- outbound

    def resolve(self, target: str) -> Peer | None:
        """Look up a peer by username, falling back to a literal address."""
        matches = self.registry.find_by_username(target)
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            addresses = ", ".join(p.address for p in matches)
            raise LookupError(
                f"{len(matches)} hosts claim the name {target!r} ({addresses}). "
                "Connect by address instead."
            )
        return self.registry.get(target)

    async def connect(self, target: str) -> Session:
        """Open (or reuse) an authenticated session with ``target``."""
        peer = self.resolve(target)
        if peer is None:
            raise LookupError(f"no peer named {target!r} has been discovered")

        existing = self.sessions.get(peer.address)
        if existing is not None and not existing.closed:
            return existing

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(peer.address, peer.chat_port),
            timeout=self.config.handshake_timeout,
        )
        try:
            channel, credentials = await initiate_handshake(
                reader,
                writer,
                identity=self.identity,
                username=self.config.username,
                timeout=self.config.handshake_timeout,
            )
        except BaseException:
            with contextlib.suppress(OSError, ConnectionError):
                writer.close()
                await writer.wait_closed()
            raise

        session = Session(reader, writer, channel, credentials, peer.address)
        await self._register(session, incoming=False)
        return session

    async def send(self, target: str, text: str) -> Session:
        session = await self.connect(target)
        await session.send(text)
        self.history.append(session.credentials.fingerprint, session.username, text, outgoing=True)
        return session

    # ---------------------------------------------------------------- plumbing

    async def _register(self, session: Session, *, incoming: bool) -> None:
        previous = self.sessions.get(session.address)
        if previous is not None and previous is not session and not previous.closed:
            await previous.close(notify=False)

        self.sessions[session.address] = session
        self.registry.mark_verified(session.address, session.credentials.fingerprint)
        trust = self.trust.check(session.username, session.credentials.fingerprint)
        session.start(self._on_message, self._on_close)
        self.events.session_opened(session, trust, incoming)

    async def _on_message(self, session: Session, text: str) -> None:
        self.history.append(session.credentials.fingerprint, session.username, text, outgoing=False)
        self.events.message_received(session, text)

    async def _on_close(self, session: Session) -> None:
        if self.sessions.get(session.address) is session:
            del self.sessions[session.address]
        self.events.session_closed(session)

    def credentials_for(self, target: str) -> PeerCredentials | None:
        for session in self.sessions.values():
            if session.username.casefold() == target.casefold():
                return session.credentials
        return None
