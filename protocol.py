"""
Wire protocol for the SSH Remote Shell System.

Every message is framed as:
    4-byte big-endian length prefix + UTF-8 JSON body

Binary payloads (terminal keystrokes/output, file chunks) are base64-encoded
inside the JSON body since JSON can't carry raw bytes.
"""
import json
import struct
import base64
import socket

HEADER_SIZE = 4
MAX_MSG_SIZE = 16 * 1024 * 1024  # 16MB safety cap per message


class ProtocolError(Exception):
    pass


def send_msg(sock: socket.socket, msg: dict) -> None:
    body = json.dumps(msg).encode("utf-8")
    if len(body) > MAX_MSG_SIZE:
        raise ProtocolError(f"message too large: {len(body)} bytes")
    header = struct.pack(">I", len(body))
    sock.sendall(header + body)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed while reading")
        buf.extend(chunk)
    return bytes(buf)


def recv_msg(sock: socket.socket) -> dict:
    header = recv_exact(sock, HEADER_SIZE)
    (length,) = struct.unpack(">I", header)
    if length > MAX_MSG_SIZE:
        raise ProtocolError(f"incoming message too large: {length} bytes")
    body = recv_exact(sock, length)
    return json.loads(body.decode("utf-8"))


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))
