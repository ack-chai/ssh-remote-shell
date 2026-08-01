"""
Generates a self-signed TLS certificate + key for the server (dev/demo use).
Requires the `openssl` CLI on PATH. Run this once before starting server.py.
"""
import subprocess
import sys


def main():
    cmd = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", "server.key", "-out", "server.crt",
        "-days", "365", "-nodes",
        "-subj", "/CN=localhost",
    ]
    print("Running:", " ".join(cmd))
    subprocess.run(cmd, check=True)
    print("Generated server.crt and server.key")


if __name__ == "__main__":
    sys.exit(main())
