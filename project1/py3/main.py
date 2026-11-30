import base64
import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DB_PATH = Path("totally_not_my_privateKeys.db")
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8080"))


def aes_key() -> bytes:
    """Load the 32-byte AES key from NOT_MY_KEY (hex or raw/base64)."""
    value = os.environ.get("NOT_MY_KEY")
    if not value:
        raise RuntimeError("NOT_MY_KEY is not set")

    for decoder in (
        lambda s: bytes.fromhex(s),
        lambda s: base64.b64decode(s, validate=True),
        lambda s: s.encode("utf-8"),
    ):
        try:
            key = decoder(value)
            if len(key) in (16, 24, 32):
                return key
        except (ValueError, base64.binascii.Error):
            pass
    raise RuntimeError("NOT_MY_KEY must encode a 16, 24, or 32-byte key")


def encrypt_private_key(pem: bytes) -> bytes:
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key()).encrypt(nonce, pem, None)
    return nonce + ciphertext


def decrypt_private_key(blob: bytes) -> bytes:
    if len(blob) < 29:
        raise ValueError("Encrypted private-key blob is truncated")
    nonce, ciphertext = blob[:12], blob[12:]
    return AESGCM(aes_key()).decrypt(nonce, ciphertext, None)


class KeyStore:
    def __init__(self, path: str | Path = DB_PATH) -> None:
        self.path = str(path)

    def initialize(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS keys(kid INTEGER PRIMARY KEY AUTOINCREMENT, key BLOB NOT NULL, exp INTEGER NOT NULL)")
            connection.execute("""CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                email TEXT UNIQUE,
                date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )""")
            connection.execute("""CREATE TABLE IF NOT EXISTS auth_logs(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_ip TEXT NOT NULL,
                request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                user_id INTEGER,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )""")

            count = connection.execute("SELECT COUNT(*) FROM keys").fetchone()[0]
            if count == 0:
                now = int(datetime.now(timezone.utc).timestamp())
                self._insert_key(connection, now - 1)
                self._insert_key(connection, now + 3600)
            connection.commit()

    @staticmethod
    def _insert_key(connection: sqlite3.Connection, expires_at: int) -> None:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        connection.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)",
            (encrypt_private_key(pem), expires_at),
        )

    def get_key(self, expired: bool = False) -> tuple[int, bytes, int] | None:
        now = int(datetime.now(timezone.utc).timestamp())
        comparison = "<=" if expired else ">"
        order = "ASC" if expired else "DESC"
        with closing(sqlite3.connect(self.path)) as connection:
            row = connection.execute(
                f"SELECT kid, key, exp FROM keys WHERE exp {comparison} ? ORDER BY exp {order}, kid LIMIT 1",
                (now,),
            ).fetchone()
        if row is None:
            return None
        return int(row[0]), decrypt_private_key(bytes(row[1])), int(row[2])

    def get_valid_keys(self) -> list[tuple[int, bytes, int]]:
        now = int(datetime.now(timezone.utc).timestamp())
        with closing(sqlite3.connect(self.path)) as connection:
            rows = connection.execute(
                "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid", (now,)
            ).fetchall()
        return [(int(kid), decrypt_private_key(bytes(encrypted)), int(exp)) for kid, encrypted, exp in rows]

    def register_user(self, username: str, email: str | None) -> tuple[str, int]:
        password = str(uuid.uuid4())
        password_hash = PasswordHasher().hash(password)
        with closing(sqlite3.connect(self.path)) as connection:
            cursor = connection.execute(
                "INSERT INTO users(username, password_hash, email) VALUES (?, ?, ?)",
                (username, password_hash, email),
            )
            connection.commit()
            return password, int(cursor.lastrowid)

    def authenticate_user(self, username: str, password: str) -> int | None:
        with closing(sqlite3.connect(self.path)) as connection:
            row = connection.execute(
                "SELECT id, password_hash FROM users WHERE username = ?", (username,)
            ).fetchone()
            if row is None:
                return None
            try:
                PasswordHasher().verify(str(row[1]), password)
            except VerifyMismatchError:
                return None
            connection.execute(
                "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?", (row[0],)
            )
            connection.commit()
            return int(row[0])

    def log_auth(self, request_ip: str, user_id: int) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(
                "INSERT INTO auth_logs(request_ip, user_id) VALUES (?, ?)",
                (request_ip, user_id),
            )
            connection.commit()


class RateLimiter:
    def __init__(self, limit: int = 10) -> None:
        self.limit = limit
        self.timestamps: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self.lock:
            recent = [stamp for stamp in self.timestamps.get(key, []) if now - stamp < 1.0]
            if len(recent) >= self.limit:
                self.timestamps[key] = recent
                return False
            recent.append(now)
            self.timestamps[key] = recent
            return True


def int_to_base64(value: int) -> str:
    length = max(1, (value.bit_length() + 7) // 8)
    return base64.urlsafe_b64encode(value.to_bytes(length, "big")).rstrip(b"=").decode("ascii")


def jwk_from_private_key(kid: int, pem: bytes) -> dict[str, str]:
    private_key = serialization.load_pem_private_key(pem, password=None)
    public_numbers = private_key.public_key().public_numbers()
    return {"alg": "RS256", "kty": "RSA", "use": "sig", "kid": str(kid), "n": int_to_base64(public_numbers.n), "e": int_to_base64(public_numbers.e)}


class JWKSRequestHandler(BaseHTTPRequestHandler):
    server: "JWKSHTTPServer"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_POST(self) -> None:
        parsed = urlparse(self.path)

        if parsed.path == "/register":
            try:
                payload = self._read_json()
                username = payload.get("username")
                email = payload.get("email")
                if not isinstance(username, str) or not username.strip():
                    self._send_json(400, {"error": "username is required"})
                    return
                if email is not None and not isinstance(email, str):
                    self._send_json(400, {"error": "email must be a string"})
                    return
                password, _ = self.server.key_store.register_user(username.strip(), email or None)
                self._send_json(201, {"password": password})
            except sqlite3.IntegrityError:
                self._send_json(409, {"error": "username or email already exists"})
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._send_json(400, {"error": "invalid JSON"})
            return

        if parsed.path != "/auth":
            self.send_error(404)
            return

        ip = self.client_address[0]
        if not self.server.rate_limiter.allow(ip):
            self.send_response(429)
            self.send_header("Retry-After", "1")
            self.end_headers()
            return

        try:
            payload = self._read_json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            payload = {}

        username = payload.get("username")
        password = payload.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            auth = self.headers.get("Authorization")
            if auth and auth.lower().startswith("basic "):
                try:
                    decoded = base64.b64decode(auth.split(None, 1)[1]).decode("utf-8")
                    username, password = decoded.split(":", 1)
                except (ValueError, UnicodeDecodeError, base64.binascii.Error):
                    username = password = None

        user_id = None
        if isinstance(username, str) and isinstance(password, str):
            user_id = self.server.key_store.authenticate_user(username, password)
        if user_id is None:
            self._send_json(401, {"error": "Unauthorized"})
            return

        query = parse_qs(parsed.query, keep_blank_values=True)
        use_expired_key = "expired" in query
        stored = self.server.key_store.get_key(expired=use_expired_key)
        if stored is None:
            self._send_json(500, {"error": "No key available"})
            return

        kid, pem, expires_at = stored
        now = int(datetime.now(timezone.utc).timestamp())
        claim_exp = now - 3600 if use_expired_key else (expires_at if expires_at > now else now + 3600)
        token = jwt.encode({"sub": username, "exp": claim_exp}, pem, algorithm="RS256", headers={"kid": str(kid)})

        self.server.key_store.log_auth(ip, user_id)
        body = token.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/.well-known/jwks.json":
            self.send_error(404)
            return
        keys = [jwk_from_private_key(kid, pem) for kid, pem, _ in self.server.key_store.get_valid_keys()]
        self._send_json(200, {"keys": keys})

    def do_PUT(self) -> None: self.send_error(405)
    def do_PATCH(self) -> None: self.send_error(405)
    def do_DELETE(self) -> None: self.send_error(405)
    def do_HEAD(self) -> None: self.send_error(405)


class JWKSHTTPServer(HTTPServer):
    def __init__(self, address: tuple[str, int], key_store: KeyStore, rate_limiter: RateLimiter | None = None) -> None:
        self.key_store = key_store
        self.rate_limiter = rate_limiter or RateLimiter()
        super().__init__(address, JWKSRequestHandler)


def main() -> None:
    # Fail early rather than starting without the required encryption key.
    aes_key()
    store = KeyStore()
    store.initialize()
    server = JWKSHTTPServer((HOST, PORT), store)
    print(f"JWKS server listening on http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
