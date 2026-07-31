"""Peer registry and discovery-message handling."""

from __future__ import annotations

import json
import time

import pytest

from p2pchat.config import Config
from p2pchat.discovery import DiscoveryService
from p2pchat.peers import PeerRegistry, PeerStatus


@pytest.fixture
def registry() -> PeerRegistry:
    return PeerRegistry(away_after=10.0, forget_after=60.0)


def test_first_sighting_is_reported_as_new(registry: PeerRegistry) -> None:
    peer, is_new = registry.observe("10.0.0.5", "ayse", 6001)
    assert is_new
    assert peer.username == "ayse"
    _, is_new_again = registry.observe("10.0.0.5", "ayse", 6001)
    assert not is_new_again
    assert len(registry) == 1


def test_username_change_is_tracked(registry: PeerRegistry) -> None:
    registry.observe("10.0.0.5", "ayse", 6001)
    registry.observe("10.0.0.5", "ayse-laptop", 6001)
    assert registry.get("10.0.0.5:6001").username == "ayse-laptop"  # type: ignore[union-attr]


def test_status_flips_to_away_after_the_window(registry: PeerRegistry) -> None:
    peer, _ = registry.observe("10.0.0.5", "ayse", 6001)
    assert registry.status_of(peer) is PeerStatus.ONLINE
    peer.last_seen = time.monotonic() - 30
    assert registry.status_of(peer) is PeerStatus.AWAY


def test_prune_drops_only_silent_peers(registry: PeerRegistry) -> None:
    fresh, _ = registry.observe("10.0.0.5", "fresh", 6001)
    stale, _ = registry.observe("10.0.0.6", "stale", 6001)
    stale.last_seen = time.monotonic() - 3600

    dropped = registry.prune()
    assert [p.username for p in dropped] == ["stale"]
    assert registry.get("10.0.0.5:6001") is fresh
    assert registry.get("10.0.0.6:6001") is None


def test_lookup_is_case_insensitive(registry: PeerRegistry) -> None:
    registry.observe("10.0.0.5", "Ayse", 6001)
    assert len(registry.find_by_username("ayse")) == 1
    assert len(registry.find_by_username("AYSE")) == 1
    assert registry.find_by_username("mehmet") == []


def test_duplicate_usernames_are_all_returned(registry: PeerRegistry) -> None:
    """Ambiguity must be visible to the caller, not silently resolved."""
    registry.observe("10.0.0.5", "ayse", 6001)
    registry.observe("10.0.0.9", "ayse", 6001)
    assert len(registry.find_by_username("ayse")) == 2


def test_iteration_tolerates_mutation(registry: PeerRegistry) -> None:
    """Registering a peer while looping must not raise 'dictionary changed size'."""
    for i in range(10):
        registry.observe(f"10.0.0.{i}", f"peer{i}", 6001)
    for peer in registry:
        registry.observe("10.0.1.1", "newcomer", 6001)
        peer.last_seen = 0.0
    assert registry.get("10.0.1.1:6001") is not None


def test_two_peers_on_one_host_both_survive(registry: PeerRegistry) -> None:
    """Keying on address alone made the second instance evict the first."""
    first, _ = registry.observe("10.0.0.5", "ayse", 6001)
    second, _ = registry.observe("10.0.0.5", "mehmet", 7001)

    assert len(registry) == 2
    assert registry.get("10.0.0.5:6001") is first
    assert registry.get("10.0.0.5:7001") is second
    assert {p.username for p in registry.active()} == {"ayse", "mehmet"}


def test_peer_key_is_address_and_port(registry: PeerRegistry) -> None:
    peer, _ = registry.observe("10.0.0.5", "ayse", 6001)
    assert peer.key == "10.0.0.5:6001"


def test_find_by_address_returns_every_peer_there(registry: PeerRegistry) -> None:
    registry.observe("10.0.0.5", "ayse", 6001)
    registry.observe("10.0.0.5", "mehmet", 7001)
    registry.observe("10.0.0.9", "zeynep", 6001)

    assert len(registry.find_by_address("10.0.0.5")) == 2
    assert len(registry.find_by_address("10.0.0.9")) == 1
    assert registry.find_by_address("10.0.0.99") == []


def test_prune_removes_the_right_entry_when_a_host_has_two(registry: PeerRegistry) -> None:
    keep, _ = registry.observe("10.0.0.5", "ayse", 6001)
    drop, _ = registry.observe("10.0.0.5", "mehmet", 7001)
    drop.last_seen = time.monotonic() - 3600

    assert [p.username for p in registry.prune()] == ["mehmet"]
    assert registry.get("10.0.0.5:6001") is keep
    assert registry.get("10.0.0.5:7001") is None


def test_mark_verified_only_touches_the_matching_username(registry: PeerRegistry) -> None:
    registry.observe("10.0.0.5", "ayse", 6001)
    registry.observe("10.0.0.5", "mehmet", 7001)

    assert registry.mark_verified("10.0.0.5", "ayse", "AAAA") == 1
    assert registry.get("10.0.0.5:6001").verified_fingerprint == "AAAA"  # type: ignore[union-attr]
    assert registry.get("10.0.0.5:7001").verified_fingerprint is None  # type: ignore[union-attr]


def test_verified_fingerprint_is_recorded(registry: PeerRegistry) -> None:
    registry.observe("10.0.0.5", "ayse", 6001, fingerprint="AAAA BBBB CCCC DDDD")
    peer = registry.get("10.0.0.5:6001")
    assert peer is not None
    assert peer.claimed_fingerprint == "AAAA BBBB CCCC DDDD"
    assert peer.verified_fingerprint is None

    registry.mark_verified("10.0.0.5", "ayse", "AAAA BBBB CCCC DDDD")
    assert peer.verified_fingerprint == "AAAA BBBB CCCC DDDD"


# ------------------------------------------------------------------ discovery


def make_service(registry: PeerRegistry) -> DiscoveryService:
    config = Config()
    config.username = "me"
    return DiscoveryService(config, registry, fingerprint="FFFF FFFF FFFF FFFF")


def announcement(**overrides: object) -> bytes:
    payload = {
        "type": "announce",
        "v": 1,
        "instance": "someone-else",
        "username": "ayse",
        "chat_port": 6001,
        "fingerprint": "AAAA BBBB CCCC DDDD",
    }
    payload.update(overrides)
    return json.dumps(payload).encode()


def test_valid_announcement_registers_a_peer(registry: PeerRegistry) -> None:
    make_service(registry)._handle_datagram(announcement(), "10.0.0.5")
    peer = registry.get("10.0.0.5:6001")
    assert peer is not None and peer.username == "ayse"


def test_own_broadcast_is_ignored(registry: PeerRegistry) -> None:
    service = make_service(registry)
    service._handle_datagram(announcement(instance=service._instance_id), "10.0.0.5")
    assert len(registry) == 0


@pytest.mark.parametrize(
    "datagram",
    [
        b"not json at all",
        b"\xff\xfe\x00",
        json.dumps({"type": "something-else"}).encode(),
        json.dumps(["not", "an", "object"]).encode(),
        announcement(v=99),
        announcement(username=""),
        announcement(username="   "),
        announcement(username=12345),
        announcement(chat_port="6001"),
        announcement(chat_port=0),
        announcement(chat_port=99999),
        b"x" * 5000,
    ],
)
def test_malformed_announcements_are_ignored(registry: PeerRegistry, datagram: bytes) -> None:
    """A hostile or buggy host on the LAN must not corrupt the registry."""
    make_service(registry)._handle_datagram(datagram, "10.0.0.5")
    assert len(registry) == 0


def test_overlong_username_is_truncated(registry: PeerRegistry) -> None:
    make_service(registry)._handle_datagram(announcement(username="x" * 500), "10.0.0.5")
    peer = registry.get("10.0.0.5:6001")
    assert peer is not None and len(peer.username) == 64


def test_two_announcements_from_one_address_register_separately(
    registry: PeerRegistry,
) -> None:
    """Two instances on one machine broadcast from the same IP; both must appear."""
    service = make_service(registry)
    service._handle_datagram(announcement(username="ayse", chat_port=6001), "10.0.0.5")
    service._handle_datagram(announcement(username="mehmet", chat_port=7001), "10.0.0.5")

    assert len(registry) == 2
    assert {p.username for p in registry.find_by_address("10.0.0.5")} == {"ayse", "mehmet"}


def test_join_callback_fires_once_per_peer(registry: PeerRegistry) -> None:
    seen: list[str] = []
    config = Config()
    config.username = "me"
    service = DiscoveryService(
        config, registry, fingerprint="F", on_join=lambda p: seen.append(p.username)
    )
    for _ in range(3):
        service._handle_datagram(announcement(), "10.0.0.5")
    assert seen == ["ayse"]
