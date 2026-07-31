"""Peer discovery over UDP broadcast.

Every instance periodically shouts "I am here" to the broadcast address and listens
for everyone else doing the same. There is no server and no bootstrap node.

Two things worth noting about the socket setup:

* ``SO_REUSEADDR`` (plus ``SO_REUSEPORT`` where it exists) lets several instances on
  one machine bind the same port, which is what makes running two peers on a single
  laptop for testing possible at all.
* Announcements are **unauthenticated**. Anyone on the LAN can broadcast any username
  or fingerprint. Discovery is a convenience for finding hosts, never a source of
  truth about identity -- that is established by the handshake in :mod:`p2pchat.session`.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import secrets
import socket
from collections.abc import Callable

from . import PROTOCOL_VERSION
from .config import Config
from .peers import Peer, PeerRegistry

log = logging.getLogger(__name__)

ANNOUNCE_TYPE = "announce"
#: An announcement is a handful of short strings; anything larger is not ours.
MAX_DATAGRAM = 2048

PeerCallback = Callable[[Peer], None]


def _noop(_: Peer) -> None:
    return None


class _AnnounceProtocol(asyncio.DatagramProtocol):
    """Feeds received datagrams into the registry."""

    def __init__(self, service: DiscoveryService) -> None:
        self._service = service

    def datagram_received(self, data: bytes, addr: tuple[str | int, ...]) -> None:
        self._service._handle_datagram(data, str(addr[0]))

    def error_received(self, exc: Exception) -> None:
        # ICMP port-unreachable and friends. Non-fatal for a broadcast socket.
        log.debug("discovery socket error: %s", exc)


class DiscoveryService:
    """Announces this peer and maintains the registry of everyone else."""

    def __init__(
        self,
        config: Config,
        registry: PeerRegistry,
        *,
        fingerprint: str,
        on_join: PeerCallback = _noop,
        on_leave: PeerCallback = _noop,
    ) -> None:
        self._config = config
        self._registry = registry
        self._fingerprint = fingerprint
        self._on_join = on_join
        self._on_leave = on_leave
        #: Distinguishes our own broadcasts from everyone else's. Needed because the
        #: loopback copy of a broadcast comes back to us with a real source address.
        self._instance_id = secrets.token_hex(8)
        self._transport: asyncio.DatagramTransport | None = None
        self._tasks: list[asyncio.Task[None]] = []

    def _make_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Not present on Windows; harmless to skip there.
        reuse_port = getattr(socket, "SO_REUSEPORT", None)
        if reuse_port is not None:
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, reuse_port, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", self._config.discovery_port))
        sock.setblocking(False)
        return sock

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _AnnounceProtocol(self), sock=self._make_socket()
        )
        self._transport = transport
        self._tasks = [
            asyncio.create_task(self._announce_loop(), name="p2pchat-announce"),
            asyncio.create_task(self._prune_loop(), name="p2pchat-prune"),
        ]
        log.info("discovery listening on udp/%d", self._config.discovery_port)

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._tasks.clear()
        if self._transport is not None:
            self._transport.close()
            self._transport = None

    def _payload(self) -> bytes:
        return json.dumps(
            {
                "type": ANNOUNCE_TYPE,
                "v": PROTOCOL_VERSION,
                "instance": self._instance_id,
                "username": self._config.username,
                "chat_port": self._config.chat_port,
                "fingerprint": self._fingerprint,
            },
            separators=(",", ":"),
        ).encode("utf-8")

    def announce_once(self) -> None:
        if self._transport is None:
            return
        try:
            self._transport.sendto(
                self._payload(), (self._config.broadcast_addr, self._config.discovery_port)
            )
        except OSError as exc:
            # A downed interface should slow us down, not kill the process.
            log.warning("could not broadcast announcement: %s", exc)

    async def _announce_loop(self) -> None:
        while True:
            self.announce_once()
            await asyncio.sleep(self._config.announce_interval)

    async def _prune_loop(self) -> None:
        while True:
            await asyncio.sleep(self._config.announce_interval)
            for peer in self._registry.prune():
                self._on_leave(peer)

    def _handle_datagram(self, data: bytes, address: str) -> None:
        if len(data) > MAX_DATAGRAM:
            return
        try:
            message = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            log.debug("ignoring non-JSON datagram from %s", address)
            return
        if not isinstance(message, dict) or message.get("type") != ANNOUNCE_TYPE:
            return
        if message.get("instance") == self._instance_id:
            return  # our own broadcast, echoed back
        if message.get("v") != PROTOCOL_VERSION:
            log.debug("ignoring announcement from %s with protocol v%s", address, message.get("v"))
            return

        username = message.get("username")
        chat_port = message.get("chat_port")
        if not isinstance(username, str) or not username.strip():
            return
        if not isinstance(chat_port, int) or not 1 <= chat_port <= 65535:
            return
        fingerprint = message.get("fingerprint")
        if fingerprint is not None and not isinstance(fingerprint, str):
            fingerprint = None

        peer, is_new = self._registry.observe(
            address=address,
            username=username.strip()[:64],
            chat_port=chat_port,
            fingerprint=fingerprint,
        )
        if is_new:
            self._on_join(peer)
