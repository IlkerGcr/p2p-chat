"""Optional on-disk chat history.

v1 wrote every message, in plaintext, to ``chat_logs/<peer ip>.log`` inside the
working directory -- and then those files got committed to the repository, which is
how a private address and a private conversation ended up published.

Two things changed. History is **off unless explicitly enabled**, and files are named
after the peer's identity fingerprint rather than their IP address, so the filename
itself leaks nothing about the network. It is still plaintext on disk: encrypting it
would need a password the user has to type, and pretending otherwise would be worse
than saying so plainly.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

log = logging.getLogger(__name__)

_UNSAFE = re.compile(r"[^A-Za-z0-9]+")


@dataclass(frozen=True, slots=True)
class HistoryEntry:
    timestamp: datetime
    username: str
    text: str
    outgoing: bool

    @property
    def direction(self) -> str:
        return "sent" if self.outgoing else "received"


def _slug(fingerprint: str) -> str:
    return _UNSAFE.sub("", fingerprint).lower() or "unknown"


class HistoryStore:
    """Append-only JSONL history, one file per peer identity."""

    def __init__(self, directory: Path, *, enabled: bool) -> None:
        self._dir = directory
        self._enabled = enabled

    @property
    def enabled(self) -> bool:
        return self._enabled

    def _path(self, fingerprint: str) -> Path:
        return self._dir / f"{_slug(fingerprint)}.jsonl"

    def append(self, fingerprint: str, username: str, text: str, *, outgoing: bool) -> None:
        if not self._enabled:
            return
        record = {
            "ts": datetime.now(UTC).isoformat(timespec="seconds"),
            "username": username,
            "outgoing": outgoing,
            "text": text,
        }
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            with self._path(fingerprint).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError as exc:
            # Losing history is annoying; crashing the chat over it is worse.
            log.warning("could not write history: %s", exc)

    def read(self, fingerprint: str) -> Iterator[HistoryEntry]:
        path = self._path(fingerprint)
        if not path.exists():
            return
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            log.warning("could not read history: %s", exc)
            return
        for line in lines:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                yield HistoryEntry(
                    timestamp=datetime.fromisoformat(record["ts"]),
                    username=record.get("username", "?"),
                    text=record["text"],
                    outgoing=bool(record.get("outgoing", False)),
                )
            except (json.JSONDecodeError, KeyError, ValueError):
                log.debug("skipping malformed history line in %s", path)
