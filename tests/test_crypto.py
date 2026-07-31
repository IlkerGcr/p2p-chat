"""Crypto tests: key agreement, transcript binding, and the record layer."""

from __future__ import annotations

from pathlib import Path

import pytest

from p2pchat.crypto import (
    CryptoError,
    EphemeralKeyPair,
    Identity,
    SecureChannel,
    b64d,
    b64e,
    build_transcript,
    derive_session_code,
    derive_traffic_keys,
    format_fingerprint,
    new_nonce,
    verify_signature,
)


def complete_exchange() -> tuple[SecureChannel, SecureChannel, bytes]:
    """Run a full handshake in-process and return both channels plus the transcript."""
    alice, bob = Identity.generate(), Identity.generate()
    eph_a, eph_b = EphemeralKeyPair.generate(), EphemeralKeyPair.generate()
    nonce_a, nonce_b = new_nonce(), new_nonce()

    transcript = build_transcript(
        initiator_identity=alice.public_bytes,
        initiator_ephemeral=eph_a.public_bytes,
        initiator_nonce=nonce_a,
        responder_identity=bob.public_bytes,
        responder_ephemeral=eph_b.public_bytes,
        responder_nonce=nonce_b,
    )
    shared_a = eph_a.exchange(eph_b.public_bytes)
    shared_b = eph_b.exchange(eph_a.public_bytes)
    assert shared_a == shared_b

    to_responder, to_initiator = derive_traffic_keys(shared_a, transcript)
    return (
        SecureChannel(to_responder, to_initiator, transcript),
        SecureChannel(to_initiator, to_responder, transcript),
        transcript,
    )


# --------------------------------------------------------------------- identity


def test_identity_is_persisted_and_reloaded(tmp_path: Path) -> None:
    path = tmp_path / "identity.key"
    first = Identity.load_or_create(path)
    assert path.exists()
    assert path.read_bytes() != b""

    second = Identity.load_or_create(path)
    assert first.public_bytes == second.public_bytes
    assert first.fingerprint == second.fingerprint


def test_identity_key_is_written_as_raw_bytes(tmp_path: Path) -> None:
    """Regression guard: text-mode writes on Windows would corrupt 0x0A bytes."""
    path = tmp_path / "identity.key"
    identity = Identity.load_or_create(path)
    assert len(path.read_bytes()) == 32
    assert Identity.load_or_create(path).public_bytes == identity.public_bytes


def test_corrupt_identity_file_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "identity.key"
    path.write_bytes(b"too short")
    with pytest.raises(CryptoError, match="not a valid identity key"):
        Identity.load_or_create(path)


def test_fingerprints_are_stable_and_distinct() -> None:
    a, b = Identity.generate(), Identity.generate()
    assert a.fingerprint == format_fingerprint(a.public_bytes)
    assert a.fingerprint != b.fingerprint
    assert len(a.fingerprint.replace(" ", "")) == 16


# ------------------------------------------------------------------- handshake


def test_signature_over_transcript_verifies() -> None:
    identity = Identity.generate()
    transcript = b"\x01" * 32
    verify_signature(identity.public_bytes, identity.sign(transcript), transcript)


def test_signature_from_a_different_key_is_rejected() -> None:
    signer, impostor = Identity.generate(), Identity.generate()
    transcript = b"\x02" * 32
    with pytest.raises(CryptoError, match="impersonation"):
        verify_signature(impostor.public_bytes, signer.sign(transcript), transcript)


def test_transcript_binds_every_input() -> None:
    """Changing any single field must change the transcript, or binding is worthless."""
    base = {
        "initiator_identity": b"a" * 32,
        "initiator_ephemeral": b"b" * 32,
        "initiator_nonce": b"c" * 32,
        "responder_identity": b"d" * 32,
        "responder_ephemeral": b"e" * 32,
        "responder_nonce": b"f" * 32,
    }
    original = build_transcript(**base)
    for field in base:
        altered = dict(base)
        altered[field] = b"z" * 32
        assert build_transcript(**altered) != original


def test_transcript_is_not_confusable_by_concatenation() -> None:
    """Length-prefixing each field stops (x, yz) from hashing the same as (xy, z)."""
    first = build_transcript(
        initiator_identity=b"ab",
        initiator_ephemeral=b"c",
        initiator_nonce=b"",
        responder_identity=b"",
        responder_ephemeral=b"",
        responder_nonce=b"",
    )
    second = build_transcript(
        initiator_identity=b"a",
        initiator_ephemeral=b"bc",
        initiator_nonce=b"",
        responder_identity=b"",
        responder_ephemeral=b"",
        responder_nonce=b"",
    )
    assert first != second


def test_mitm_cannot_produce_a_matching_transcript() -> None:
    """An attacker relaying with its own ephemeral key yields a different transcript."""
    alice, bob, mallory = Identity.generate(), Identity.generate(), EphemeralKeyPair.generate()
    eph_a, eph_b = EphemeralKeyPair.generate(), EphemeralKeyPair.generate()
    nonce_a, nonce_b = new_nonce(), new_nonce()

    honest = build_transcript(
        initiator_identity=alice.public_bytes,
        initiator_ephemeral=eph_a.public_bytes,
        initiator_nonce=nonce_a,
        responder_identity=bob.public_bytes,
        responder_ephemeral=eph_b.public_bytes,
        responder_nonce=nonce_b,
    )
    relayed = build_transcript(
        initiator_identity=alice.public_bytes,
        initiator_ephemeral=mallory.public_bytes,
        initiator_nonce=nonce_a,
        responder_identity=bob.public_bytes,
        responder_ephemeral=eph_b.public_bytes,
        responder_nonce=nonce_b,
    )
    assert honest != relayed
    # Bob signs what he saw; Alice checks against what she saw. The check fails.
    with pytest.raises(CryptoError, match="impersonation"):
        verify_signature(bob.public_bytes, bob.sign(relayed), honest)


def test_traffic_keys_are_directional_and_distinct() -> None:
    transcript = b"t" * 32
    forward, backward = derive_traffic_keys(b"s" * 32, transcript)
    assert forward != backward
    assert len(forward) == len(backward) == 32


def test_key_derivation_is_deterministic_and_transcript_bound() -> None:
    secret = b"s" * 32
    assert derive_traffic_keys(secret, b"a" * 32) == derive_traffic_keys(secret, b"a" * 32)
    assert derive_traffic_keys(secret, b"a" * 32) != derive_traffic_keys(secret, b"b" * 32)


def test_session_code_is_six_digits_and_transcript_bound() -> None:
    code = derive_session_code(b"t" * 32, b"s" * 32)
    assert len(code) == 6 and code.isdigit()
    assert code != derive_session_code(b"u" * 32, b"s" * 32)


# ---------------------------------------------------------------- record layer


def test_messages_flow_in_both_directions() -> None:
    alice, bob, _ = complete_exchange()
    seq, blob = alice.seal("selam")
    assert bob.open(seq, blob) == "selam"
    seq, blob = bob.seal("aleyküm selam")
    assert alice.open(seq, blob) == "aleyküm selam"


def test_sequence_numbers_increment() -> None:
    alice, bob, _ = complete_exchange()
    for expected in range(5):
        seq, blob = alice.seal(f"message {expected}")
        assert seq == expected
        assert bob.open(seq, blob) == f"message {expected}"


def test_replaying_a_record_is_refused() -> None:
    alice, bob, _ = complete_exchange()
    seq, blob = alice.seal("transfer 100 lira")
    assert bob.open(seq, blob) == "transfer 100 lira"
    with pytest.raises(CryptoError, match="replayed or out-of-order"):
        bob.open(seq, blob)


def test_reordered_record_is_refused() -> None:
    alice, bob, _ = complete_exchange()
    first = alice.seal("one")
    second = alice.seal("two")
    assert bob.open(*second) == "two"
    with pytest.raises(CryptoError, match="replayed or out-of-order"):
        bob.open(*first)


def test_tampered_ciphertext_fails_authentication() -> None:
    alice, bob, _ = complete_exchange()
    seq, blob = alice.seal("pay Ilker 10 lira")
    raw = bytearray(b64d(blob))
    raw[0] ^= 0x01
    with pytest.raises(CryptoError, match="failed authentication"):
        bob.open(seq, b64e(bytes(raw)))


def test_record_from_another_session_is_rejected() -> None:
    """Binding the transcript as AAD stops records being replayed into a new session."""
    alice, _, _ = complete_exchange()
    _, other_bob, _ = complete_exchange()
    seq, blob = alice.seal("hello")
    with pytest.raises(CryptoError, match="failed authentication"):
        other_bob.open(seq, blob)


def test_nonce_is_never_reused_for_a_key() -> None:
    alice, _, _ = complete_exchange()
    seen = {alice.seal("same text")[0] for _ in range(100)}
    assert len(seen) == 100


def test_identical_plaintexts_produce_different_ciphertexts() -> None:
    alice, _, _ = complete_exchange()
    assert alice.seal("repeat")[1] != alice.seal("repeat")[1]


def test_wrong_key_size_is_refused() -> None:
    with pytest.raises(CryptoError, match="32 bytes"):
        SecureChannel(b"short", b"y" * 32, b"t" * 32)


def test_non_base64_ciphertext_is_refused() -> None:
    _, bob, _ = complete_exchange()
    with pytest.raises(CryptoError, match="base64"):
        bob.open(0, "!!! not base64 !!!")


@pytest.mark.parametrize("bad", ["0", 1.5, None, True])
def test_non_integer_sequence_is_refused(bad: object) -> None:
    _, bob, _ = complete_exchange()
    with pytest.raises(CryptoError, match="must be an integer"):
        bob.open(bad, b64e(b"x"))  # type: ignore[arg-type]


def test_malformed_peer_keys_are_reported() -> None:
    eph = EphemeralKeyPair.generate()
    with pytest.raises(CryptoError, match="malformed ephemeral key"):
        eph.exchange(b"too short")
    with pytest.raises(CryptoError, match="malformed identity key"):
        verify_signature(b"too short", b"x" * 64, b"transcript")
