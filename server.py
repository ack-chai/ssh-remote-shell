"""
SSH Remote Shell System - Server

A secure multi-user remote terminal server over TLS.

Features:
  - TLS-encrypted sockets (ssl module) for confidentiality/integrity
  - One thread per connection -> concurrent multi-user sessions
  - Interactive PTY-backed shell sessions (real bash, not a toy REPL)
  - File upload / download between client and server
  - Per-session command logging + a central audit log
  - Live session registry ("who's connected right now")
  - Remote system monitoring (load/mem/disk) queryable by clients

Wire format: see protocol.py (length-prefixed JSON, base64 binary payloads).
"""
import argparse
import fcntl
import os
import pty
import select
import signal
import socket
import ssl
import struct
import termios
import threading
import time

from protocol import send_msg, recv_msg, b64e, b64d, ProtocolError
from auth import UserStore
from monitor import get_system_stats

LOG_DIR = "logs"
TRANSFER_DIR = "transfers"
AUDIT_LOG = os.path.join(LOG_DIR, "audit.log")

# ---- shared, thread-safe session registry ---------------------------------
sessions = {}
sessions_lock = threading.Lock()
_session_counter = 0
_session_counter_lock = threading.Lock()


def next_session_id() -> int:
    global _session_counter
    with _session_counter_lock:
        _session_counter += 1
        return _session_counter


def audit(line: str) -> None:
    os.makedirs(LOG_DIR, exist_ok=True)
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(AUDIT_LOG, "a") as f:
        f.write(f"[{ts}] {line}\n")


def register_session(session_id, username, addr, mode):
    with sessions_lock:
        sessions[session_id] = {
            "username": username,
            "addr": f"{addr[0]}:{addr[1]}",
            "mode": mode,
            "start": time.time(),
        }


def unregister_session(session_id):
    with sessions_lock:
        sessions.pop(session_id, None)


def list_sessions():
    with sessions_lock:
        return [
            {
                "session_id": sid,
                "username": info["username"],
                "addr": info["addr"],
                "mode": info["mode"],
                "duration_seconds": round(time.time() - info["start"], 1),
            }
            for sid, info in sessions.items()
        ]


# ---- auth -------------------------------------------------------------------
def authenticate(conn, users: UserStore, addr):
    msg = recv_msg(conn)
    if msg.get("type") != "AUTH":
        send_msg(conn, {"type": "AUTH_FAIL", "reason": "expected AUTH message"})
        return None
    username = msg.get("username", "")
    password = msg.get("password", "")
    if users.check(username, password):
        send_msg(conn, {"type": "AUTH_OK"})
        audit(f"AUTH_OK user={username} addr={addr[0]}:{addr[1]}")
        return username
    send_msg(conn, {"type": "AUTH_FAIL", "reason": "invalid credentials"})
    audit(f"AUTH_FAIL user={username} addr={addr[0]}:{addr[1]}")
    return None


# ---- shell mode: interactive PTY relay --------------------------------------
def handle_shell(conn, username, session_id):
    os.makedirs(LOG_DIR, exist_ok=True)
    log_path = os.path.join(LOG_DIR, f"{username}_{session_id}.log")
    log_f = open(log_path, "a", buffering=1)
    log_f.write(f"\n=== session start {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n")

    pid, master_fd = pty.fork()
    if pid == 0:
        # child process: replace ourselves with a real shell
        shell = os.environ.get("SHELL", "/bin/bash")
        os.execvp(shell, [shell])
        os._exit(1)  # only reached if execvp fails

    stop = threading.Event()
    input_buf = bytearray()

    def pty_to_socket():
        try:
            while not stop.is_set():
                r, _, _ = select.select([master_fd], [], [], 0.5)
                if master_fd in r:
                    try:
                        data = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    send_msg(conn, {"type": "OUTPUT", "data": b64e(data)})
        except (BrokenPipeError, ConnectionError, OSError):
            pass
        finally:
            stop.set()

    reader_thread = threading.Thread(target=pty_to_socket, daemon=True)
    reader_thread.start()

    try:
        while not stop.is_set():
            msg = recv_msg(conn)
            mtype = msg.get("type")
            if mtype == "INPUT":
                data = b64d(msg["data"])
                os.write(master_fd, data)
                for b in data:
                    if b in (13, 10):  # CR / LF -> completed line
                        if input_buf.strip():
                            log_f.write(input_buf.decode(errors="replace") + "\n")
                        input_buf.clear()
                    else:
                        input_buf.append(b)
            elif mtype == "RESIZE":
                cols, rows = msg.get("cols", 80), msg.get("rows", 24)
                winsz = struct.pack("HHHH", rows, cols, 0, 0)
                fcntl.ioctl(master_fd, termios.TIOCSWINSZ, winsz)
            elif mtype == "EXIT":
                break
    except (ProtocolError, ConnectionError, OSError):
        pass
    finally:
        stop.set()
        try:
            os.kill(pid, signal.SIGHUP)
            os.waitpid(pid, 0)
        except (ProcessLookupError, ChildProcessError):
            pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        log_f.write(f"=== session end {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n")
        log_f.close()


# ---- file transfer -----------------------------------------------------------
def handle_upload(conn, username):
    os.makedirs(TRANSFER_DIR, exist_ok=True)
    meta = recv_msg(conn)
    if meta.get("type") != "FILE_META":
        send_msg(conn, {"type": "ERROR", "reason": "expected FILE_META"})
        return
    filename = os.path.basename(meta["filename"])
    dest_path = os.path.join(TRANSFER_DIR, f"{username}_{filename}")
    total_bytes = 0
    with open(dest_path, "wb") as f:
        while True:
            msg = recv_msg(conn)
            if msg["type"] == "FILE_CHUNK":
                data = b64d(msg["data"])
                f.write(data)
                total_bytes += len(data)
            elif msg["type"] == "FILE_END":
                break
    send_msg(conn, {"type": "FILE_OK", "bytes": total_bytes, "path": dest_path})
    audit(f"UPLOAD user={username} file={filename} bytes={total_bytes}")


def handle_download(conn, username):
    req = recv_msg(conn)
    if req.get("type") != "FILE_REQUEST":
        send_msg(conn, {"type": "ERROR", "reason": "expected FILE_REQUEST"})
        return
    filename = os.path.basename(req["filename"])
    candidates = [
        os.path.join(TRANSFER_DIR, filename),
        os.path.join(TRANSFER_DIR, f"{username}_{filename}"),
    ]
    src_path = next((p for p in candidates if os.path.isfile(p)), None)
    if not src_path:
        send_msg(conn, {"type": "ERROR", "reason": "file not found"})
        return
    send_msg(conn, {"type": "FILE_META", "filename": filename,
                     "size": os.path.getsize(src_path)})
    with open(src_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            send_msg(conn, {"type": "FILE_CHUNK", "data": b64e(chunk)})
    send_msg(conn, {"type": "FILE_END"})
    audit(f"DOWNLOAD user={username} file={filename}")


# ---- monitoring ---------------------------------------------------------------
def handle_monitor(conn, username):
    stats = get_system_stats()
    stats["active_sessions"] = list_sessions()
    send_msg(conn, {"type": "MONITOR_RESULT", "data": stats})
    audit(f"MONITOR user={username}")


# ---- per-connection dispatcher -------------------------------------------------
def client_thread(conn, addr, users: UserStore):
    session_id = next_session_id()
    username = None
    try:
        username = authenticate(conn, users, addr)
        if not username:
            return
        mode_msg = recv_msg(conn)
        mode = mode_msg.get("mode", "shell")
        register_session(session_id, username, addr, mode)
        audit(f"SESSION_START id={session_id} user={username} mode={mode} "
              f"addr={addr[0]}:{addr[1]}")

        if mode == "shell":
            handle_shell(conn, username, session_id)
        elif mode == "upload":
            handle_upload(conn, username)
        elif mode == "download":
            handle_download(conn, username)
        elif mode == "monitor":
            handle_monitor(conn, username)
        else:
            send_msg(conn, {"type": "ERROR", "reason": f"unknown mode {mode}"})
    except (ConnectionError, ProtocolError, OSError):
        pass
    except Exception as e:
        audit(f"ERROR id={session_id} user={username} err={e}")
    finally:
        unregister_session(session_id)
        audit(f"SESSION_END id={session_id} user={username}")
        try:
            conn.close()
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description="SSH Remote Shell System - Server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8022)
    parser.add_argument("--cert", default="server.crt")
    parser.add_argument("--key", default="server.key")
    parser.add_argument("--users-file", default="users.json")
    args = parser.parse_args()

    users = UserStore(args.users_file)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=args.cert, keyfile=args.key)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    sock.listen(50)

    print(f"[server] listening on {args.host}:{args.port} (TLS)")
    audit(f"SERVER_START host={args.host} port={args.port}")

    try:
        while True:
            raw_conn, addr = sock.accept()
            try:
                conn = context.wrap_socket(raw_conn, server_side=True)
            except ssl.SSLError as e:
                audit(f"TLS_HANDSHAKE_FAIL addr={addr[0]}:{addr[1]} err={e}")
                raw_conn.close()
                continue
            t = threading.Thread(target=client_thread, args=(conn, addr, users), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\n[server] shutting down")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
