"""
User store + password hashing.

Uses PBKDF2-HMAC-SHA256 (stdlib hashlib, no external deps like bcrypt needed).
Users are stored in a JSON file: {"username": {"password_hash": "salt$hash"}}
"""
import json
import os
import hashlib
import secrets
import threading

ITERATIONS = 200_000


def hash_password(password: str, salt: bytes = None) -> str:
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"{salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, hash_hex = stored.split("$")
    except ValueError:
        return False
    salt = bytes.fromhex(salt_hex)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return secrets.compare_digest(dk.hex(), hash_hex)


class UserStore:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        if not os.path.exists(path):
            with open(path, "w") as f:
                json.dump({}, f)

    def _load(self) -> dict:
        with open(self.path) as f:
            return json.load(f)

    def _save(self, data: dict) -> None:
        with open(self.path, "w") as f:
            json.dump(data, f, indent=2)

    def add_user(self, username: str, password: str) -> None:
        with self._lock:
            data = self._load()
            data[username] = {"password_hash": hash_password(password)}
            self._save(data)

    def check(self, username: str, password: str) -> bool:
        with self._lock:
            data = self._load()
        user = data.get(username)
        if not user:
            return False
        return verify_password(password, user["password_hash"])
