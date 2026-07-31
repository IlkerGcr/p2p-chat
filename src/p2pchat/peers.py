"""In-memory registry of peers seen on the network.

v1 used ``peers.txt`` as shared mutable state between three threads: the discovery
loop rewrote the whole file on every broadcast while the status monitor iterated the
same dict and the chat modules read the file back. That is a data race and a
``RuntimeError: dictionary changed size during iteration`` waiting to happen.

Here the registry is plain in-memory state owned by the single asyncio event loop.
There is no lock because there is no concurrency to guard against: coroutines only
yield at ``await`` points, and none of these methods await.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import StrEnum


class PeerStatus(StrEnum):
    ONLINE = "online"
    AWAY = "away"


@dataclass(slots=True)
class Peer:
    """One host we have heard an announcement from."""

    address: str
    username: str
    chat_port: int
    #: Fingerprint the peer *claims* in its broadcast. Announcements are unsigned, so
    #: this is a display hint only -- the authenticated value comes from the handshake.
    claimed_fingerprint: str | None = None
    #: Fingerprint actually proven during a completed handshake.
    verified_fingerprint: str | None = None
    last_seen: float = field(default_factory=time.monotonic)

    def status(self, *, away_after: float, now: float | None = None) -> PeerStatus:
        elapsed = (time.monotonic() if now is None else now) - self.last_seen
        return PeerStatus.ONLINE if elapsed <= away_after else PeerStatus.AWAY


class PeerRegistry:
    """Tracks who is on the network, keyed by IP address."""

    def __init__(self, *, away_after: float, forget_after: float) -> None:
        self._peers: dict[str, Peer] = {}
        self._away_after = away_after
        self._forget_after = forget_after

    def __len__(self) -> int:
        return len(self._peers)

    def __iter__(self) -> Iterator[Peer]:
        # Iterate a snapshot so callers can mutate the registry while looping.
        return iter(list(self._peers.values()))

    def observe(
        self,
        address: str,
        username: str,
        chat_port: int,
        fingerprint: str | None = None,
    ) -> tuple[Peer, bool]:
        """Record an announcement. Returns the peer and whether it is newly seen."""
        existing = self._peers.get(address)
        if existing is None:
            peer = Peer(
                address=address,
                username=username,
                chat_port=chat_port,
                claimed_fingerprint=fingerprint,
            )
            self._peers[address] = peer
            return peer, True

        existing.username = username
        existing.chat_port = chat_port
        existing.claimed_fingerprint = fingerprint
        existing.last_seen = time.monotonic()
        return existing, False

    def get(self, address: str) -> Peer | None:
        return self._peers.get(address)

    def find_by_username(self, username: str) -> list[Peer]:
        """All peers announcing ``username``.

        Returns a list rather than a single peer on purpose: usernames are
        self-asserted, so two hosts can claim the same one. v1 silently picked
        whichever line came first in the file.
        """
        target = username.casefold()
        return [p for p in self._peers.values() if p.username.casefold() == target]

    def mark_verified(self, address: str, fingerprint: str) -> None:
        peer = self._peers.get(address)
        if peer is not None:
            peer.verified_fingerprint = fingerprint

    def active(self) -> list[Peer]:
        """Peers still worth showing, most recently seen first."""
        return sorted(self._peers.values(), key=lambda p: p.last_seen, reverse=True)

    def prune(self) -> list[Peer]:
        """Drop peers that have been silent past ``forget_after``. Returns the dropped."""
        now = time.monotonic()
        stale = [p for p in self._peers.values() if now - p.last_seen > self._forget_after]
        for peer in stale:
            del self._peers[peer.address]
        return stale

    def status_of(self, peer: Peer) -> PeerStatus:
        return peer.status(away_after=self._away_after)
