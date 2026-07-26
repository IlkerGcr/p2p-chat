# P2P LAN Chat

A peer-to-peer chat application for local networks, written in Python. Peers automatically discover each other via UDP broadcast, and can exchange messages either in plaintext or through a Diffie-Hellman-negotiated, encrypted secure channel.

## Features
- Automatic peer discovery on the local network (UDP broadcast, port 6000)
- Online/away status tracking based on last-seen timestamps
- Direct TCP messaging (port 6001)
- Optional "secure chat" mode: Diffie-Hellman key exchange + Triple DES encryption
- Persistent per-peer chat history (`chat_logs/`)
- Simple command-line interface (`users`, `chat`, `history`, `help`, `exit`)

## How it works
- `serviceAnnouncer.py` periodically broadcasts the local username over UDP.
- `peerDiscovery.py` listens for those broadcasts and maintains a list of known peers in `peers.txt`, tracking online/away status.
- `chat_listener.py` runs a TCP server that accepts plaintext or DH-encrypted messages.
- `chat_initiator.py` connects to a peer and sends a message, optionally performing a Diffie-Hellman handshake first.
- `dh.py` implements a simple modular-exponentiation-based Diffie-Hellman key exchange.
- `main.py` ties everything together behind a command prompt.

## Running it
```bash
python main.py
```
Enter a username, then use `chat`, `users`, `history`, `help`, or `exit`.

> Peer discovery relies on UDP broadcast, so all peers must be on the same local network/subnet.

## Tech stack
Python 3 · sockets (UDP/TCP) · threading · `pyDes` (Triple DES)

## Note on security
The Diffie-Hellman implementation here uses a small prime for demonstration purposes and is **not cryptographically secure** — see `SORUNLAR.md` for details. This project demonstrates the DH/encryption workflow rather than providing production-grade security.
