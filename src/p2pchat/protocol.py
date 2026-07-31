"""Wire protocol: length-prefixed JSON frames over TCP.

TCP is a byte stream, not a message stream. v1 called ``conn.recv(2048)`` once per
message and assumed the result was exactly one complete message -- which silently
breaks the moment a message exceeds the buffer or the kernel splits it across
segments. Every frame here is prefixed with its length, so the reader always knows
where a message ends.

Frame layout::

    +--------+------------------+
    | 4 byte | length bytes     |
    | length | UTF-8 JSON object|
    +--------+------------------+

The length is an unsigned big-endian 32-bit integer and is capped by
:data:`MAX_FRAME_SIZE` so a hostile peer cannot make us allocate arbitrary memory.
"""

from __future__ import annotations

import asyncio
import json
import struct
from enum import StrEnum
from typing import Any

#: Refuse frames larger than this. Chat messages are tiny; anything approaching
#: this limit is a bug or an attack.
MAX_FRAME_SIZE = 1 << 20  # 1 MiB

_LENGTH_STRUCT = struct.Struct(">I")
LENGTH_PREFIX_SIZE = _LENGTH_STRUCT.size


class MessageType(StrEnum):
    """Every message that can appear on the wire."""

    #: Initiator -> responder. Opens an authenticated handshake.
    HELLO = "hello"
    #: Responder -> initiator. Carries the responder's signature over the transcript.
    HELLO_ACK = "hello_ack"
    #: Initiator -> responder. Carries the initiator's signature; completes the handshake.
    HELLO_FIN = "hello_fin"
    #: Either direction. An AES-GCM sealed chat message.
    CHAT = "chat"
    #: Either direction. Graceful session teardown.
    BYE = "bye"


class ProtocolError(Exception):
    """A peer sent something that does not conform to the protocol."""


def encode_frame(payload: dict[str, Any]) -> bytes:
    """Serialise ``payload`` into a length-prefixed frame."""
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_FRAME_SIZE:
        raise ProtocolError(f"frame of {len(body)} bytes exceeds the {MAX_FRAME_SIZE} byte limit")
    return _LENGTH_STRUCT.pack(len(body)) + body


def decode_payload(body: bytes) -> dict[str, Any]:
    """Parse a frame body that has already been read off the wire."""
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"frame body is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ProtocolError(f"frame body must be a JSON object, got {type(payload).__name__}")
    return payload


async def read_frame(reader: asyncio.StreamReader) -> dict[str, Any]:
    """Read exactly one frame.

    Raises :class:`ProtocolError` on a malformed or oversized frame and
    :class:`asyncio.IncompleteReadError` if the peer disconnects mid-frame.
    """
    header = await reader.readexactly(LENGTH_PREFIX_SIZE)
    (length,) = _LENGTH_STRUCT.unpack(header)
    if length > MAX_FRAME_SIZE:
        raise ProtocolError(f"peer announced a {length} byte frame, limit is {MAX_FRAME_SIZE}")
    body = await reader.readexactly(length)
    return decode_payload(body)


async def write_frame(writer: asyncio.StreamWriter, payload: dict[str, Any]) -> None:
    """Write one frame and flush it."""
    writer.write(encode_frame(payload))
    await writer.drain()


def require(payload: dict[str, Any], key: str) -> Any:
    """Fetch ``key`` from ``payload`` or raise :class:`ProtocolError`."""
    if key not in payload:
        raise ProtocolError(f"message is missing required field {key!r}")
    return payload[key]


def require_str(payload: dict[str, Any], key: str) -> str:
    value = require(payload, key)
    if not isinstance(value, str):
        raise ProtocolError(f"field {key!r} must be a string, got {type(value).__name__}")
    return value


def message_type(payload: dict[str, Any]) -> MessageType:
    """Extract and validate the ``type`` discriminator."""
    raw = require_str(payload, "type")
    try:
        return MessageType(raw)
    except ValueError as exc:
        raise ProtocolError(f"unknown message type {raw!r}") from exc
