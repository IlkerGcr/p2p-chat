"""Framing tests.

The cases that matter are the ones where a message does not arrive as one tidy
``recv()`` result.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from p2pchat.protocol import (
    LENGTH_PREFIX_SIZE,
    MAX_FRAME_SIZE,
    MessageType,
    ProtocolError,
    decode_payload,
    encode_frame,
    message_type,
    read_frame,
    require_str,
)


def make_reader(data: bytes, *, eof: bool = True) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    if eof:
        reader.feed_eof()
    return reader


def test_frame_is_length_prefixed() -> None:
    frame = encode_frame({"type": "chat"})
    length = int.from_bytes(frame[:LENGTH_PREFIX_SIZE], "big")
    assert length == len(frame) - LENGTH_PREFIX_SIZE
    assert json.loads(frame[LENGTH_PREFIX_SIZE:]) == {"type": "chat"}


def test_round_trip_preserves_unicode() -> None:
    payload = {"type": "chat", "body": "merhaba dünya — 🔐"}
    assert decode_payload(encode_frame(payload)[LENGTH_PREFIX_SIZE:]) == payload


async def test_reads_two_frames_from_one_buffer() -> None:
    """Two messages delivered in a single TCP segment must not be conflated."""
    reader = make_reader(encode_frame({"type": "chat", "n": 1}) + encode_frame({"type": "bye"}))
    assert (await read_frame(reader))["n"] == 1
    assert (await read_frame(reader))["type"] == "bye"


async def test_reads_frame_split_across_segments() -> None:
    """A frame dribbled in seven bytes at a time must still reassemble."""
    frame = encode_frame({"type": "chat", "body": "x" * 5000})
    reader = asyncio.StreamReader()

    async def dribble() -> None:
        for start in range(0, len(frame), 7):
            reader.feed_data(frame[start : start + 7])
            await asyncio.sleep(0)
        reader.feed_eof()

    task = asyncio.create_task(dribble())
    payload = await read_frame(reader)
    await task
    assert payload["body"] == "x" * 5000


async def test_message_larger_than_a_typical_socket_buffer_survives() -> None:
    body = "ş" * 4000  # multi-byte, and past any single-read buffer size
    reader = make_reader(encode_frame({"type": "chat", "body": body}))
    assert (await read_frame(reader))["body"] == body


async def test_truncated_frame_raises_incomplete_read() -> None:
    frame = encode_frame({"type": "chat"})
    reader = make_reader(frame[:-3])
    with pytest.raises(asyncio.IncompleteReadError):
        await read_frame(reader)


async def test_oversized_announced_length_is_refused() -> None:
    """A hostile peer must not be able to make us allocate a huge buffer."""
    reader = make_reader((MAX_FRAME_SIZE + 1).to_bytes(LENGTH_PREFIX_SIZE, "big") + b"junk")
    with pytest.raises(ProtocolError, match="limit is"):
        await read_frame(reader)


def test_encoding_an_oversized_payload_is_refused() -> None:
    with pytest.raises(ProtocolError, match="exceeds"):
        encode_frame({"body": "x" * (MAX_FRAME_SIZE + 1)})


@pytest.mark.parametrize("body", [b"not json", b'"a string"', b"[1,2,3]", b"\xff\xfe"])
def test_malformed_bodies_are_rejected(body: bytes) -> None:
    with pytest.raises(ProtocolError):
        decode_payload(body)


def test_message_type_validation() -> None:
    assert message_type({"type": "chat"}) is MessageType.CHAT
    with pytest.raises(ProtocolError, match="unknown message type"):
        message_type({"type": "definitely_not_a_type"})
    with pytest.raises(ProtocolError, match="missing required field"):
        message_type({})


def test_require_str_rejects_wrong_type() -> None:
    with pytest.raises(ProtocolError, match="must be a string"):
        require_str({"seq": 5}, "seq")
