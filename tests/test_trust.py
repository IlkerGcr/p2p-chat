"""Trust-on-first-use store."""

from __future__ import annotations

from pathlib import Path

from p2pchat.trust import TrustStore, TrustVerdict

FINGERPRINT = "AAAA BBBB CCCC DDDD"
OTHER = "1111 2222 3333 4444"


def test_first_sighting_is_recorded(tmp_path: Path) -> None:
    store = TrustStore.load(tmp_path / "known.json")
    result = store.check("ayse", FINGERPRINT)
    assert result.verdict is TrustVerdict.NEW
    assert not result.is_suspicious


def test_same_fingerprint_is_known(tmp_path: Path) -> None:
    store = TrustStore.load(tmp_path / "known.json")
    store.check("ayse", FINGERPRINT)
    assert store.check("ayse", FINGERPRINT).verdict is TrustVerdict.KNOWN


def test_changed_fingerprint_is_flagged(tmp_path: Path) -> None:
    """The whole point: impersonation of a known contact must be loud."""
    store = TrustStore.load(tmp_path / "known.json")
    store.check("ayse", FINGERPRINT)
    result = store.check("ayse", OTHER)
    assert result.verdict is TrustVerdict.CHANGED
    assert result.is_suspicious
    assert result.previous_fingerprint == FINGERPRINT


def test_records_survive_a_restart(tmp_path: Path) -> None:
    path = tmp_path / "known.json"
    TrustStore.load(path).check("ayse", FINGERPRINT)
    assert TrustStore.load(path).check("ayse", FINGERPRINT).verdict is TrustVerdict.KNOWN


def test_usernames_are_case_insensitive(tmp_path: Path) -> None:
    store = TrustStore.load(tmp_path / "known.json")
    store.check("Ayse", FINGERPRINT)
    assert store.check("AYSE", FINGERPRINT).verdict is TrustVerdict.KNOWN


def test_replace_accepts_a_new_key(tmp_path: Path) -> None:
    store = TrustStore.load(tmp_path / "known.json")
    store.check("ayse", FINGERPRINT)
    store.replace("ayse", OTHER)
    assert store.check("ayse", OTHER).verdict is TrustVerdict.KNOWN


def test_forget_removes_an_entry(tmp_path: Path) -> None:
    store = TrustStore.load(tmp_path / "known.json")
    store.check("ayse", FINGERPRINT)
    assert store.forget("ayse")
    assert not store.forget("ayse")
    assert store.check("ayse", OTHER).verdict is TrustVerdict.NEW


def test_corrupt_store_degrades_instead_of_crashing(tmp_path: Path) -> None:
    path = tmp_path / "known.json"
    path.write_text("{ this is not json", encoding="utf-8")
    assert TrustStore.load(path).check("ayse", FINGERPRINT).verdict is TrustVerdict.NEW


def test_non_string_entries_are_dropped(tmp_path: Path) -> None:
    path = tmp_path / "known.json"
    path.write_text('{"ayse": 42, "mehmet": "AAAA"}', encoding="utf-8")
    store = TrustStore.load(path)
    assert store.known() == {"mehmet": "AAAA"}
