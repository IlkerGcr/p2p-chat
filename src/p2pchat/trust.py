"""Trust-on-first-use store for peer identity keys.

The handshake proves that the peer holds the private half of some identity key. It
cannot tell you *whose* key that is -- that is the key distribution problem, and no
amount of cryptography inside one program solves it.

What we can do is notice change. The first time a username appears we record its
fingerprint; every later session checks against that record. An attacker who wants to
impersonate someone you have already talked to has to make you ignore a loud warning,
rather than succeeding silently the way they would against v1.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

log = logging.getLogger(__name__)


class TrustVerdict(StrEnum):
    #: Never seen this username before; recorded now.
    NEW = "new"
    #: Username and fingerprint match what we recorded earlier.
    KNOWN = "known"
    #: Username matches but the fingerprint does not. Treat as hostile until explained.
    CHANGED = "changed"


@dataclass(frozen=True, slots=True)
class TrustResult:
    verdict: TrustVerdict
    fingerprint: str
    #: Populated only when the verdict is :attr:`TrustVerdict.CHANGED`.
    previous_fingerprint: str | None = None

    @property
    def is_suspicious(self) -> bool:
        return self.verdict is TrustVerdict.CHANGED


class TrustStore:
    """Remembers which fingerprint belongs to which username."""

    def __init__(self, path: Path, entries: dict[str, str] | None = None) -> None:
        self._path = path
        self._entries: dict[str, str] = entries or {}

    @classmethod
    def load(cls, path: Path) -> TrustStore:
        if not path.exists():
            return cls(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            # A corrupt store must not stop the app; it degrades to first-use trust.
            log.warning("could not read %s (%s); starting with an empty trust store", path, exc)
            return cls(path)
        if not isinstance(data, dict):
            return cls(path)
        entries = {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}
        return cls(path, entries)

    def save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # Write to a sibling then replace, so a crash mid-write cannot truncate the store.
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._entries, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self._path)

    def check(self, username: str, fingerprint: str) -> TrustResult:
        """Compare ``fingerprint`` against what we know, recording it if new."""
        key = username.casefold()
        known = self._entries.get(key)
        if known is None:
            self._entries[key] = fingerprint
            self.save()
            return TrustResult(TrustVerdict.NEW, fingerprint)
        if known == fingerprint:
            return TrustResult(TrustVerdict.KNOWN, fingerprint)
        return TrustResult(TrustVerdict.CHANGED, fingerprint, previous_fingerprint=known)

    def replace(self, username: str, fingerprint: str) -> None:
        """Accept a changed fingerprint after the user confirms it out of band."""
        self._entries[username.casefold()] = fingerprint
        self.save()

    def forget(self, username: str) -> bool:
        removed = self._entries.pop(username.casefold(), None) is not None
        if removed:
            self.save()
        return removed

    def known(self) -> dict[str, str]:
        return dict(self._entries)
