"""
SSH Remote Shell System - Client

Connects to the server over TLS. Four modes:
  shell     interactive PTY terminal session (like `ssh host`)
  upload    send a local file to the server   (like `scp local host:`)
  download  fetch a remote file from server    (like `scp host:remote local`)
  monitor   query live system stats + active sessions
"""
import argparse
import getpass
import os
import select
import socket
import ssl
import sys
import termios
import tty

from protocol import send_msg, recv_msg, b64e, b64d


def connect(host, port, cafile):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if cafile:
        context.load_verify_locations(cafile=cafile)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED
    else:
        # demo/dev mode: trust the self-signed cert without verification
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port))
    return context.wrap_socket(raw, server_hostname=host)


def authenticate(conn, username, password):
    send_msg(conn, {"type": "AUTH", "username": username, "password": password})
    reply = recv_msg(conn)
    if reply.get("type") != "AUTH_OK":
        print(f"[client] auth failed: {reply.get('reason')}")
        return False
    return True


def run_shell(conn):
    send_msg(conn, {"type": "MODE", "mode": "shell"})
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        while True:
            r, _, _ = select.select([conn, fd], [], [])
            if fd in r:
                data = os.read(fd, 1024)
                if not data:
                    break
                send_msg(conn, {"type": "INPUT", "data": b64e(data)})
            if conn in r:
                try:
                    msg = recv_msg(conn)
                except ConnectionError:
                    break
                if msg.get("type") == "OUTPUT":
                    os.write(sys.stdout.fileno(), b64d(msg["data"]))
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        print("\n[client] session closed")


def run_upload(conn, local_path, remote_name):
    send_msg(conn, {"type": "MODE", "mode": "upload"})
    size = os.path.getsize(local_path)
    send_msg(conn, {"type": "FILE_META", "filename": remote_name, "size": size})
    sent = 0
    with open(local_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            send_msg(conn, {"type": "FILE_CHUNK", "data": b64e(chunk)})
            sent += len(chunk)
            print(f"\r[client] uploaded {sent}/{size} bytes", end="", flush=True)
    send_msg(conn, {"type": "FILE_END"})
    reply = recv_msg(conn)
    print()
    print(f"[client] {reply}")


def run_download(conn, remote_name, local_path):
    send_msg(conn, {"type": "MODE", "mode": "download"})
    send_msg(conn, {"type": "FILE_REQUEST", "filename": remote_name})
    meta = recv_msg(conn)
    if meta.get("type") == "ERROR":
        print(f"[client] error: {meta.get('reason')}")
        return
    total = meta.get("size", 0)
    written = 0
    with open(local_path, "wb") as f:
        while True:
            msg = recv_msg(conn)
            if msg["type"] == "FILE_CHUNK":
                data = b64d(msg["data"])
                f.write(data)
                written += len(data)
                print(f"\r[client] downloaded {written}/{total} bytes", end="", flush=True)
            elif msg["type"] == "FILE_END":
                break
    print(f"\n[client] saved to {local_path}")


def run_monitor(conn):
    send_msg(conn, {"type": "MODE", "mode": "monitor"})
    reply = recv_msg(conn)
    data = reply.get("data", {})
    print("=== Remote system stats ===")
    for k, v in data.items():
        if k == "active_sessions":
            continue
        print(f"{k}: {v}")
    print("\n=== Active sessions ===")
    for s in data.get("active_sessions", []):
        print(s)


def add_common_args(p):
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8022)
    p.add_argument("-u", "--user", required=True)
    p.add_argument("--cafile", default=None, help="server cert to verify against")


def build_parser():
    parser = argparse.ArgumentParser(description="SSH Remote Shell System - Client")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_shell = sub.add_parser("shell", help="interactive terminal session")
    add_common_args(p_shell)

    p_upload = sub.add_parser("upload", help="send a local file to the server")
    add_common_args(p_upload)
    p_upload.add_argument("local_path")
    p_upload.add_argument("remote_name")

    p_download = sub.add_parser("download", help="fetch a remote file")
    add_common_args(p_download)
    p_download.add_argument("remote_name")
    p_download.add_argument("local_path")

    p_monitor = sub.add_parser("monitor", help="query remote system stats")
    add_common_args(p_monitor)

    return parser


def main():
    parsed = build_parser().parse_args()

    password = getpass.getpass(f"Password for {parsed.user}: ")
    conn = connect(parsed.host, parsed.port, parsed.cafile)
    if not authenticate(conn, parsed.user, password):
        conn.close()
        sys.exit(1)

    if parsed.mode == "shell":
        run_shell(conn)
    elif parsed.mode == "upload":
        run_upload(conn, parsed.local_path, parsed.remote_name)
    elif parsed.mode == "download":
        run_download(conn, parsed.remote_name, parsed.local_path)
    elif parsed.mode == "monitor":
        run_monitor(conn)

    conn.close()


if __name__ == "__main__":
    main()
