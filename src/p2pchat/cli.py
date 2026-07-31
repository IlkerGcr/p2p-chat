"""Terminal interface.

v1 read commands with a bare ``input()`` while three background threads printed to
the same stdout, so an incoming message would land in the middle of whatever you were
typing. ``prompt_toolkit``'s ``patch_stdout`` fixes that properly: the input line is
redrawn below any output that arrives while you type.

Messages are rendered as ``FormattedText`` tuples rather than markup strings, so text
that a peer controls can never be interpreted as formatting.
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime

from prompt_toolkit import PromptSession
from prompt_toolkit.completion import WordCompleter
from prompt_toolkit.formatted_text import FormattedText
from prompt_toolkit.patch_stdout import patch_stdout
from prompt_toolkit.shortcuts import print_formatted_text
from prompt_toolkit.styles import Style

from .config import Config
from .node import ChatNode
from .peers import Peer, PeerStatus
from .session import Session
from .trust import TrustResult, TrustVerdict

STYLE = Style.from_dict(
    {
        "ts": "#888888",
        "them": "#00afd7 bold",
        "me": "#5faf5f bold",
        "sys": "#af8700",
        "warn": "#d70000 bold",
        "dim": "#888888",
        "prompt": "#5faf5f",
    }
)

COMMANDS = [
    "/chat",
    "/msg",
    "/users",
    "/sessions",
    "/verify",
    "/trust",
    "/history",
    "/whoami",
    "/help",
    "/quit",
]

HELP = """
Type a message and press Enter to send it to whoever you are chatting with.

  /chat <user>          Open an encrypted session and make it the active chat
  /msg <user> <text>    Send one message without changing the active chat
  /users                List peers discovered on the network
  /sessions             List open encrypted sessions
  /verify [user]        Show the session code and fingerprint to compare out of band
  /trust <user>         Accept a changed fingerprint for a user
  /history <user>       Show stored history (only if history is enabled)
  /whoami               Show your own identity fingerprint
  /help                 Show this
  /quit                 Exit
"""


def _now() -> str:
    return datetime.now().strftime("%H:%M")


class ConsoleUI:
    """Implements :class:`p2pchat.node.NodeEvents` and drives the prompt loop."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.active: str | None = None
        self._session: PromptSession[str] = PromptSession(
            completer=WordCompleter(COMMANDS, sentence=True),
            complete_while_typing=True,
        )

    # ------------------------------------------------------------- rendering

    def _emit(self, parts: list[tuple[str, str]]) -> None:
        print_formatted_text(FormattedText(parts), style=STYLE)

    def notice(self, text: str) -> None:
        self._emit([("class:sys", f"· {text}")])

    def warn(self, text: str) -> None:
        self._emit([("class:warn", f"! {text}")])

    def info(self, text: str) -> None:
        self._emit([("class:dim", f"  {text}")])

    # ----------------------------------------------------------- node events

    def peer_joined(self, peer: Peer) -> None:
        self.notice(f"{peer.username} appeared on the network ({peer.address})")

    def peer_left(self, peer: Peer) -> None:
        self.notice(f"{peer.username} has gone quiet")

    def session_opened(self, session: Session, trust: TrustResult, incoming: bool) -> None:
        verb = "accepted a session from" if incoming else "connected to"
        self.notice(f"{verb} {session.username} ({session.address}) — encrypted")

        if trust.verdict is TrustVerdict.NEW:
            self.info(f"first contact; remembering fingerprint {trust.fingerprint}")
            self.info(f"session code {session.credentials.session_code} — compare it with them")
        elif trust.verdict is TrustVerdict.CHANGED:
            self.warn(f"{session.username}'s identity key CHANGED since you last talked.")
            self.info(f"previously {trust.previous_fingerprint}")
            self.info(f"now        {trust.fingerprint}")
            self.warn("This is what an impersonation attempt looks like. Verify before replying.")
            self.info(f"If the change is legitimate, run: /trust {session.username}")

        if self.active is None and not incoming:
            self.active = session.username

    def session_closed(self, session: Session) -> None:
        self.notice(f"session with {session.username} closed")
        if self.active and self.active.casefold() == session.username.casefold():
            self.active = None

    def message_received(self, session: Session, text: str) -> None:
        self._emit(
            [
                ("class:ts", f"[{_now()}] "),
                ("class:them", f"{session.username}: "),
                ("", text),
            ]
        )
        if self.active is None:
            self.active = session.username

    def _echo_sent(self, username: str, text: str) -> None:
        self._emit(
            [
                ("class:ts", f"[{_now()}] "),
                ("class:me", "you: "),
                ("", text),
                ("class:dim", f"  → {username}"),
            ]
        )

    # -------------------------------------------------------------- commands

    async def _cmd_users(self, node: ChatNode) -> None:
        peers = node.registry.active()
        if not peers:
            self.info("nobody discovered yet — peers announce every few seconds")
            return
        self._emit([("class:sys", f"· {len(peers)} peer(s) on the network")])
        for peer in peers:
            status = node.registry.status_of(peer)
            marker = "online" if status is PeerStatus.ONLINE else "away  "
            verified = peer.verified_fingerprint
            tag = f"verified {verified}" if verified else "not yet authenticated"
            self.info(f"{marker}  {peer.username:<16} {peer.address:<15} {tag}")

    async def _cmd_sessions(self, node: ChatNode) -> None:
        if not node.sessions:
            self.info("no open sessions")
            return
        for session in node.sessions.values():
            active = " (active)" if self.active == session.username else ""
            self.info(
                f"{session.username:<16} {session.address:<15} "
                f"code {session.credentials.session_code}{active}"
            )

    async def _cmd_verify(self, node: ChatNode, target: str | None) -> None:
        name = target or self.active
        if not name:
            self.warn("usage: /verify <user>")
            return
        credentials = node.credentials_for(name)
        if credentials is None:
            self.warn(f"no open session with {name!r}")
            return
        self.info(f"peer fingerprint : {credentials.fingerprint}")
        self.info(f"your fingerprint : {node.fingerprint}")
        self.info(f"session code     : {credentials.session_code}")
        self.info("Both sides must see the same session code. If they differ, someone is relaying.")

    async def _cmd_trust(self, node: ChatNode, target: str) -> None:
        credentials = node.credentials_for(target)
        if credentials is None:
            self.warn(f"no open session with {target!r}; connect first so there is a key to trust")
            return
        node.trust.replace(target, credentials.fingerprint)
        self.notice(f"recorded {credentials.fingerprint} as {target}'s identity")

    async def _cmd_history(self, node: ChatNode, target: str) -> None:
        if not node.history.enabled:
            self.info("history is disabled; start with --save-history to keep a local log")
            return
        credentials = node.credentials_for(target)
        fingerprint = (
            credentials.fingerprint if credentials else node.trust.known().get(target.casefold())
        )
        if not fingerprint:
            self.warn(f"no known identity for {target!r}")
            return
        entries = list(node.history.read(fingerprint))
        if not entries:
            self.info(f"no stored history with {target}")
            return
        for entry in entries:
            who = "you" if entry.outgoing else entry.username
            self._emit(
                [
                    ("class:ts", f"[{entry.timestamp.astimezone():%Y-%m-%d %H:%M}] "),
                    ("class:me" if entry.outgoing else "class:them", f"{who}: "),
                    ("", entry.text),
                ]
            )

    async def _send(self, node: ChatNode, target: str, text: str) -> None:
        try:
            session = await node.send(target, text)
        except LookupError as exc:
            self.warn(str(exc))
        except (TimeoutError, OSError) as exc:
            self.warn(f"could not reach {target}: {exc}")
        except Exception as exc:  # handshake failures surface here
            self.warn(f"session with {target} failed: {exc}")
        else:
            self._echo_sent(session.username, text)

    async def _dispatch(self, node: ChatNode, line: str) -> bool:
        """Handle one line. Returns False when the user asked to quit."""
        if not line.strip():
            return True

        if not line.startswith("/"):
            if self.active is None:
                self.warn("no active chat — use /chat <user> first, or /users to see who is around")
            else:
                await self._send(node, self.active, line)
            return True

        command, _, rest = line[1:].partition(" ")
        rest = rest.strip()
        command = command.lower()

        if command in {"quit", "exit"}:
            return False
        if command == "help":
            self.info(HELP.strip())
        elif command == "users":
            await self._cmd_users(node)
        elif command == "sessions":
            await self._cmd_sessions(node)
        elif command == "whoami":
            self.info(f"{self.config.username} — fingerprint {node.fingerprint}")
        elif command == "verify":
            await self._cmd_verify(node, rest or None)
        elif command == "trust":
            if not rest:
                self.warn("usage: /trust <user>")
            else:
                await self._cmd_trust(node, rest)
        elif command == "history":
            if not rest:
                self.warn("usage: /history <user>")
            else:
                await self._cmd_history(node, rest)
        elif command == "chat":
            if not rest:
                self.warn("usage: /chat <user>")
            else:
                try:
                    session = await node.connect(rest)
                except LookupError as exc:
                    self.warn(str(exc))
                except Exception as exc:
                    self.warn(f"could not open a session with {rest}: {exc}")
                else:
                    self.active = session.username
                    self.notice(f"now chatting with {session.username}")
        elif command == "msg":
            target, _, text = rest.partition(" ")
            if not target or not text.strip():
                self.warn("usage: /msg <user> <text>")
            else:
                await self._send(node, target, text.strip())
        else:
            self.warn(f"unknown command /{command} — try /help")
        return True

    # ------------------------------------------------------------- main loop

    async def run(self, node: ChatNode) -> None:
        self.notice(f"you are {self.config.username} — fingerprint {node.fingerprint}")
        self.info(
            f"listening on tcp/{self.config.chat_port}, "
            f"announcing on udp/{self.config.discovery_port}"
        )
        self.info("type /help for commands")

        with patch_stdout(raw=True):
            while True:
                target = self.active or "no chat"
                try:
                    line = await self._session.prompt_async(
                        FormattedText([("class:prompt", f"[{target}] > ")]), style=STYLE
                    )
                except (EOFError, KeyboardInterrupt):
                    break
                try:
                    if not await self._dispatch(node, line):
                        break
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.warn(f"command failed: {exc}")

        with contextlib.suppress(Exception):
            self.notice("shutting down")
