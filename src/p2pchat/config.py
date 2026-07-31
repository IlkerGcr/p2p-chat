"""Runtime configuration.

Every value has a working default, can be overridden by an environment variable
(``P2PCHAT_*``), and can be overridden again by a command-line flag. Nothing that
depends on the host network is hard-coded -- v1 shipped with ``BROADCAST_IP =
'192.168.1.255'`` baked into the source, which silently failed on any other subnet.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_DISCOVERY_PORT = 6000
DEFAULT_CHAT_PORT = 6001

#: Limited broadcast. Every IPv4 host on the local link accepts it and no router
#: forwards it, so it works on any subnet without needing the netmask.
DEFAULT_BROADCAST_ADDR = "255.255.255.255"


def _env_str(name: str, default: str) -> str:
    return os.environ.get(f"P2PCHAT_{name}", default)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(f"P2PCHAT_{name}")
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"P2PCHAT_{name} must be an integer, got {raw!r}") from exc


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(f"P2PCHAT_{name}")
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"P2PCHAT_{name} must be a number, got {raw!r}") from exc


def default_state_dir() -> Path:
    """Directory holding the identity key and chat history.

    Honours ``XDG_STATE_HOME`` on Unix and ``LOCALAPPDATA`` on Windows so we never
    write into the current working directory the way v1 did.
    """
    override = os.environ.get("P2PCHAT_STATE_DIR")
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "p2pchat"
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "p2pchat"


@dataclass(slots=True)
class Config:
    """Everything the application needs to know about its environment."""

    username: str = ""

    discovery_port: int = field(
        default_factory=lambda: _env_int("DISCOVERY_PORT", DEFAULT_DISCOVERY_PORT)
    )
    chat_port: int = field(default_factory=lambda: _env_int("CHAT_PORT", DEFAULT_CHAT_PORT))
    broadcast_addr: str = field(
        default_factory=lambda: _env_str("BROADCAST_ADDR", DEFAULT_BROADCAST_ADDR)
    )

    #: How often we announce ourselves.
    announce_interval: float = field(default_factory=lambda: _env_float("ANNOUNCE_INTERVAL", 5.0))
    #: A peer that has not announced within this window is shown as "away".
    away_after: float = field(default_factory=lambda: _env_float("AWAY_AFTER", 15.0))
    #: A peer that has not announced within this window is dropped entirely.
    forget_after: float = field(default_factory=lambda: _env_float("FORGET_AFTER", 900.0))

    #: Abort a handshake that does not complete in this many seconds.
    handshake_timeout: float = field(default_factory=lambda: _env_float("HANDSHAKE_TIMEOUT", 10.0))

    state_dir: Path = field(default_factory=default_state_dir)
    #: Persist plaintext chat history to disk. Off by default: v1 wrote every
    #: message to an unencrypted file named after the peer's IP address.
    save_history: bool = field(default_factory=lambda: _env_str("SAVE_HISTORY", "0") == "1")

    @property
    def identity_path(self) -> Path:
        return self.state_dir / "identity.key"

    @property
    def history_dir(self) -> Path:
        return self.state_dir / "history"

    def ensure_state_dir(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
