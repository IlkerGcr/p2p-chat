"""In-memory registry of peers seen on the network.

Peers are keyed by ``address:chat_port`` rather than by address alone. An address is
not a unique identifier for a peer: two instances on one machine announce from the
same IP, and keying on that alone makes the second one silently evict the first.

The registry is plain in-memory state owned by the single asyncio event loop. There is
no lock because there is no concurrency to guard against: coroutines only yield at
``await`` points, and none of these methods await.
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

    @property
    def key(self) -> str:
        """What the registry files this peer under, and how a user can name it."""
        return f"{self.address}:{self.chat_port}"

    def status(self, *, away_after: float, now: float | None = None) -> PeerStatus:
        elapsed = (time.monotonic() if now is None else now) - self.last_seen
        return PeerStatus.ONLINE if elapsed <= away_after else PeerStatus.AWAY


class PeerRegistry:
    """Tracks who is on the network, keyed by ``address:chat_port``."""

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
        key = f"{address}:{chat_port}"
        existing = self._peers.get(key)
        if existing is None:
            peer = Peer(
                address=address,
                username=username,
                chat_port=chat_port,
                claimed_fingerprint=fingerprint,
            )
            self._peers[key] = peer
            return peer, True

        existing.username = username
        existing.claimed_fingerprint = fingerprint
        existing.last_seen = time.monotonic()
        return existing, False

    def get(self, key: str) -> Peer | None:
        """Look up by the exact ``address:chat_port`` key."""
        return self._peers.get(key)

    def find_by_address(self, address: str) -> list[Peer]:
        """Every peer announcing from ``address``, which may be more than one."""
        return [p for p in self._peers.values() if p.address == address]

    def find_by_username(self, username: str) -> list[Peer]:
        """All peers announcing ``username``.

        Returns a list rather than a single peer on purpose: usernames are
        self-asserted, so two hosts can claim the same one and the caller has to
        decide what that means instead of silently getting whichever came first.
        """
        target = username.casefold()
        return [p for p in self._peers.values() if p.username.casefold() == target]

    def mark_verified(self, address: str, username: str, fingerprint: str) -> int:
        """Record a fingerprint proven by a handshake. Returns how many entries matched.

        A completed handshake tells us the peer's address and its authenticated
        username, but not which port it advertises, so this matches on both rather
        than on the registry key.
        """
        target = username.casefold()
        matched = 0
        for peer in self._peers.values():
            if peer.address == address and peer.username.casefold() == target:
                peer.verified_fingerprint = fingerprint
                matched += 1
        return matched

    def active(self) -> list[Peer]:
        """Peers still worth showing, most recently seen first."""
        return sorted(self._peers.values(), key=lambda p: p.last_seen, reverse=True)

    def prune(self) -> list[Peer]:
        """Drop peers that have been silent past ``forget_after``. Returns the dropped."""
        now = time.monotonic()
        stale = [p for p in self._peers.values() if now - p.last_seen > self._forget_after]
        for peer in stale:
            del self._peers[peer.key]
        return stale

    def status_of(self, peer: Peer) -> PeerStatus:
        return peer.status(away_after=self._away_after)
