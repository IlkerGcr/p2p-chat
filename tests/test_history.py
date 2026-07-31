"""Optional history storage."""

from __future__ import annotations

from pathlib import Path

from p2pchat.history import HistoryStore

FINGERPRINT = "AAAA BBBB CCCC DDDD"


def test_disabled_store_writes_nothing(tmp_path: Path) -> None:
    """History is opt-in: nothing reaches disk unless the user asked for it."""
    store = HistoryStore(tmp_path, enabled=False)
    store.append(FINGERPRINT, "ayse", "gizli", outgoing=False)
    assert list(tmp_path.iterdir()) == []
    assert list(store.read(FINGERPRINT)) == []


def test_enabled_store_round_trips(tmp_path: Path) -> None:
    store = HistoryStore(tmp_path, enabled=True)
    store.append(FINGERPRINT, "ayse", "merhaba", outgoing=False)
    store.append(FINGERPRINT, "ayse", "selam", outgoing=True)

    entries = list(store.read(FINGERPRINT))
    assert [e.text for e in entries] == ["merhaba", "selam"]
    assert [e.direction for e in entries] == ["received", "sent"]


def test_filename_is_derived_from_fingerprint_not_address(tmp_path: Path) -> None:
    """Filenames must not leak network addresses if the directory is ever shared."""
    store = HistoryStore(tmp_path, enabled=True)
    store.append(FINGERPRINT, "ayse", "merhaba", outgoing=False)
    names = [p.name for p in tmp_path.iterdir()]
    assert names == ["aaaabbbbccccdddd.jsonl"]
    assert not any("." in name.removesuffix(".jsonl") for name in names)


def test_unicode_is_preserved(tmp_path: Path) -> None:
    store = HistoryStore(tmp_path, enabled=True)
    store.append(FINGERPRINT, "ayşe", "günaydın 🌅", outgoing=False)
    assert next(iter(store.read(FINGERPRINT))).text == "günaydın 🌅"


def test_malformed_lines_are_skipped(tmp_path: Path) -> None:
    store = HistoryStore(tmp_path, enabled=True)
    store.append(FINGERPRINT, "ayse", "good", outgoing=False)
    target = tmp_path / "aaaabbbbccccdddd.jsonl"
    target.write_text(target.read_text(encoding="utf-8") + "{ broken\n\n", encoding="utf-8")
    assert [e.text for e in store.read(FINGERPRINT)] == ["good"]


def test_reading_an_unknown_peer_is_empty(tmp_path: Path) -> None:
    assert list(HistoryStore(tmp_path, enabled=True).read("ffff")) == []
