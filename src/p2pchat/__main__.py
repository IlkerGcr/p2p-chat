"""Command-line entry point."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from . import __version__
from .cli import ConsoleUI
from .config import Config, default_state_dir
from .crypto import CryptoError
from .node import ChatNode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="p2pchat",
        description="Serverless LAN chat with authenticated end-to-end encryption.",
    )
    parser.add_argument("-u", "--username", help="name to announce (prompted if omitted)")
    parser.add_argument("--chat-port", type=int, help="TCP port to accept sessions on")
    parser.add_argument("--discovery-port", type=int, help="UDP port for announcements")
    parser.add_argument(
        "--broadcast",
        metavar="ADDR",
        help="broadcast address for announcements (default: 255.255.255.255)",
    )
    parser.add_argument(
        "--state-dir",
        help=f"where to keep the identity key and history (default: {default_state_dir()})",
    )
    parser.add_argument(
        "--save-history",
        action="store_true",
        help="write received and sent messages to disk in plaintext (off by default)",
    )
    parser.add_argument("-v", "--verbose", action="count", default=0, help="repeat for more logs")
    parser.add_argument("--version", action="version", version=f"p2pchat {__version__}")
    return parser


def configure_logging(verbosity: int) -> None:
    level = {0: logging.WARNING, 1: logging.INFO}.get(verbosity, logging.DEBUG)
    logging.basicConfig(
        level=level, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr
    )


def build_config(args: argparse.Namespace) -> Config:
    from pathlib import Path

    config = Config()
    if args.chat_port is not None:
        config.chat_port = args.chat_port
    if args.discovery_port is not None:
        config.discovery_port = args.discovery_port
    if args.broadcast:
        config.broadcast_addr = args.broadcast
    if args.state_dir:
        config.state_dir = Path(args.state_dir).expanduser()
    if args.save_history:
        config.save_history = True

    username = args.username or input("Username: ")
    username = username.strip()
    if not username:
        raise SystemExit("A username is required.")
    config.username = username[:64]
    return config


async def main_async(config: Config) -> int:
    ui = ConsoleUI(config)
    node = ChatNode(config, events=ui)
    try:
        await node.start()
    except OSError as exc:
        print(
            f"Could not start: {exc}\n"
            f"Is another instance already using tcp/{config.chat_port} "
            f"or udp/{config.discovery_port}?",
            file=sys.stderr,
        )
        return 1
    try:
        await ui.run(node)
    finally:
        await node.stop()
    return 0


def run() -> int:
    args = build_parser().parse_args()
    configure_logging(args.verbose)
    try:
        config = build_config(args)
    except (EOFError, KeyboardInterrupt):
        return 130
    try:
        return asyncio.run(main_async(config))
    except CryptoError as exc:
        print(f"Identity error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(run())
