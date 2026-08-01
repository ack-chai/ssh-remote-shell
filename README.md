# SSH Remote Shell System

[![CI](https://github.com/ack-chai/ssh-remote-shell/actions/workflows/ci.yml/badge.svg)](https://github.com/ack-chai/ssh-remote-shell/actions/workflows/ci.yml)

A secure remote terminal platform for executing commands and managing Linux
systems over encrypted connections — built from scratch in Python (stdlib
only, no paramiko/psutil) to demonstrate operating systems, networking,
concurrency, and systems engineering fundamentals rather than wrapping an
existing SSH library.

## Features

- **Encrypted transport** — every connection is wrapped in TLS (`ssl` module).
  A custom length-prefixed JSON wire protocol (`protocol.py`) carries control
  messages and base64-encoded binary payloads (keystrokes, terminal output,
  file chunks) over the encrypted socket.
- **Interactive terminal sessions** — the server forks a real PTY (`pty.fork`)
  and execs the user's shell, then relays bytes bidirectionally between the
  PTY and the socket, so you get a genuine bash session (job control, prompts,
  `vim`, etc.) — not a fake command-eval loop.
- **Multiple concurrent users** — one thread per connection (`threading`), so
  many users can hold live interactive sessions at once. A lock-protected
  session registry tracks who is connected right now, from where, and in
  what mode.
- **Authentication** — username/password checked against salted PBKDF2-HMAC-
  SHA256 hashes (200k iterations), stored in `users.json`. No plaintext
  passwords ever touch disk.
- **File transfer** — chunked upload/download between client and server,
  independent of the shell channel (like `scp` alongside `ssh`).
- **Command logging** — every completed command line typed in a shell
  session is appended to a per-session log (`logs/<user>_<session_id>.log`).
  A separate `logs/audit.log` records every auth attempt, session start/end,
  upload, download, and monitor query across the whole server.
- **Remote system monitoring** — clients can query live host stats (load
  average, memory, disk usage) plus the current session table, all read
  from `/proc` and `os`/`shutil` with no external dependency.

## Architecture

```
client.py  <--TLS socket-->  server.py
                                 |
                4 modes dispatched per connection:
                 shell     -> pty.fork() + bidirectional relay thread
                 upload    -> chunked write to transfers/
                 download  -> chunked read from transfers/
                 monitor   -> /proc + session registry snapshot
```

Each TCP connection: TLS handshake -> `AUTH` -> `AUTH_OK`/`AUTH_FAIL` ->
`MODE` select -> mode-specific message loop -> disconnect. The server never
blocks on one client while serving another; each connection gets its own
thread and its own PTY (for shell mode), synchronized only through the
lock-guarded session registry.

## Setup

```bash
git clone https://github.com/ack-chai/ssh-remote-shell.git
cd ssh-remote-shell

# 1. Generate a self-signed TLS cert (dev/demo — use a CA-signed cert in prod)
python3 generate_cert.py

# 2. Create a user
python3 create_user.py alice

# 3. Start the server
python3 server.py --port 8022
```

## Usage

```bash
# Interactive shell (like `ssh`)
python3 client.py shell -u alice --host 127.0.0.1 --port 8022

# Upload a file (like `scp local.txt host:`)
python3 client.py upload -u alice local.txt remote.txt

# Download a file (like `scp host:remote.txt local.txt`)
python3 client.py download -u alice remote.txt local_copy.txt

# Check server health + who else is connected
python3 client.py monitor -u alice
```

By default the client trusts the server's self-signed cert without
verification (`--cafile` omitted) — fine for local/dev use. Pass
`--cafile server.crt` to verify against a known certificate instead.

## Design notes / trade-offs

- **Why a custom protocol instead of raw SSH?** The goal was to demonstrate
  understanding of the underlying primitives (PTYs, socket framing, TLS,
  thread-per-connection concurrency) rather than depend on `paramiko`, which
  would hide exactly the systems-level work this project is meant to show.
- **Why separate connections per mode instead of channel multiplexing?**
  Real SSH multiplexes shell/exec/sftp over one connection using an internal
  channel protocol. This implementation instead opens a fresh authenticated
  TLS connection per mode (closer to how `ssh` and `scp` are separate
  invocations) — simpler to reason about and test, at the cost of an extra
  round-trip per file transfer or monitor query. Multiplexing would be the
  natural next iteration.
- **Password hashing** uses stdlib PBKDF2 instead of bcrypt/argon2 to keep
  the project dependency-free; for production use, argon2id is preferable.
- **Command logging** buffers input bytes until a line terminator, so it
  logs completed commands rather than raw keystroke-by-keystroke input.

## Tested

Verified locally: TLS handshake + auth, a real interactive `bash` session
through the PTY relay, byte-exact file upload/download round-trip, and two
independent users holding concurrent live shell sessions simultaneously
(visible in a third connection's `monitor` query while both were active).
