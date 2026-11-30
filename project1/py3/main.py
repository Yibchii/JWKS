from __future__ import annotations

import base64
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

DB_PATH = Path("totally_not_my_privateKeys.db")
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8080"))


class KeyStore:
    def __init__(self, path: str | Path = DB_PATH) -> None:
        self.path = str(path)

    def initialize(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS keys(
                    kid INTEGER PRIMARY KEY AUTOINCREMENT,
                    key BLOB NOT NULL,
                    exp INTEGER NOT NULL
                )"""
            )

            count = connection.execute(
                "SELECT COUNT(*) FROM keys"
            ).fetchone()[0]

            if count == 0:
                now = int(datetime.now(timezone.utc).timestamp())
                self._insert_key(connection, now - 1)
                self._insert_key(connection, now + 3600)

            connection.commit()

    @staticmethod
    def _insert_key(
        connection: sqlite3.Connection,
        expires_at: int,
    ) -> None:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        connection.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)",
            (pem, expires_at),
        )

    def get_key(
        self,
        expired: bool = False,
    ) -> tuple[int, bytes, int] | None:
        now = int(datetime.now(timezone.utc).timestamp())
        comparison = "<=" if expired else ">"
        order = "ASC" if expired else "DESC"

        query = (
            f"SELECT kid, key, exp FROM keys "
            f"WHERE exp {comparison} ? "
            f"ORDER BY exp {order}, kid LIMIT 1"
        )

        with closing(sqlite3.connect(self.path)) as connection:
            row = connection.execute(query, (now,)).fetchone()

        if row is None:
            return None

        return int(row[0]), bytes(row[1]), int(row[2])

    def get_valid_keys(self) -> list[tuple[int, bytes, int]]:
        now = int(datetime.now(timezone.utc).timestamp())

        with closing(sqlite3.connect(self.path)) as connection:
            rows = connection.execute(
                "SELECT kid, key, exp FROM keys "
                "WHERE exp > ? ORDER BY kid",
                (now,),
            ).fetchall()

        return [
            (int(kid), bytes(pem), int(exp))
            for kid, pem, exp in rows
        ]


def int_to_base64(value: int) -> str:
    length = max(1, (value.bit_length() + 7) // 8)
    encoded = base64.urlsafe_b64encode(
        value.to_bytes(length, "big")
    )
    return encoded.rstrip(b"=").decode("ascii")


def jwk_from_private_key(kid: int, pem: bytes) -> dict[str, str]:
    private_key = serialization.load_pem_private_key(
        pem,
        password=None,
    )
    public_numbers = private_key.public_key().public_numbers()

    return {
        "alg": "RS256",
        "kty": "RSA",
        "use": "sig",
        "kid": str(kid),
        "n": int_to_base64(public_numbers.n),
        "e": int_to_base64(public_numbers.e),
    }


class JWKSRequestHandler(BaseHTTPRequestHandler):
    server: "JWKSHTTPServer"

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
    ) -> None:
        body = json.dumps(payload).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)

        if parsed.path != "/auth":
            self.send_error(404)
            return

        query = parse_qs(parsed.query, keep_blank_values=True)
        use_expired_key = "expired" in query

        stored = self.server.key_store.get_key(
            expired=use_expired_key
        )

        if stored is None:
            self._send_json(
                500,
                {"error": "No key available for requested expiry"},
            )
            return

        kid, pem, expires_at = stored
        now = int(datetime.now(timezone.utc).timestamp())

        if use_expired_key:
            claim_exp = now - 3600
        else:
            claim_exp = (
                expires_at
                if expires_at > now
                else now + 3600
            )

        token = jwt.encode(
            {
                "user": "userABC",
                "exp": claim_exp,
            },
            pem,
            algorithm="RS256",
            headers={"kid": str(kid)},
        )

        body = token.encode("utf-8")

        self.send_response(200)
        self.send_header(
            "Content-Type",
            "text/plain; charset=utf-8",
        )
        self.send_header(
            "Content-Length",
            str(len(body)),
        )
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)

        if parsed.path != "/.well-known/jwks.json":
            self.send_error(404)
            return

        keys = [
            jwk_from_private_key(kid, pem)
            for kid, pem, _ in self.server.key_store.get_valid_keys()
        ]

        self._send_json(200, {"keys": keys})

    def do_PUT(self) -> None:
        self.send_error(405)

    def do_PATCH(self) -> None:
        self.send_error(405)

    def do_DELETE(self) -> None:
        self.send_error(405)

    def do_HEAD(self) -> None:
        self.send_error(405)


class JWKSHTTPServer(HTTPServer):
    def __init__(
        self,
        address: tuple[str, int],
        key_store: KeyStore,
    ) -> None:
        self.key_store = key_store
        super().__init__(
            address,
            JWKSRequestHandler,
        )


def main() -> None:
    store = KeyStore()
    store.initialize()

    server = JWKSHTTPServer(
        (HOST, PORT),
        store,
    )

    print(
        f"JWKS server listening "
        f"on http://{HOST}:{PORT}"
    )

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()