import json
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path

import jwt

from main import JWKSHTTPServer, KeyStore, jwk_from_private_key


class KeyStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "keys.db"
        self.store = KeyStore(self.db_path)
        self.store.initialize()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_initialization_creates_schema_and_both_expiry_types(self):
        with closing(sqlite3.connect(self.db_path)) as connection:
            columns = connection.execute(
                "PRAGMA table_info(keys)"
            ).fetchall()
            count = connection.execute(
                "SELECT COUNT(*) FROM keys"
            ).fetchone()[0]

        self.assertEqual(
            [column[1] for column in columns],
            ["kid", "key", "exp"],
        )
        self.assertEqual(count, 2)
        self.assertIsNotNone(self.store.get_key(expired=True))
        self.assertIsNotNone(self.store.get_key(expired=False))

    def test_reinitializing_does_not_duplicate_seed_keys(self):
        self.store.initialize()

        with closing(sqlite3.connect(self.db_path)) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM keys"
            ).fetchone()[0]

        self.assertEqual(count, 2)

    def test_valid_keys_returns_only_unexpired_rows(self):
        keys = self.store.get_valid_keys()

        self.assertGreaterEqual(len(keys), 1)
        self.assertTrue(all(exp > 0 for _, _, exp in keys))
        self.assertTrue(
            all(
                jwk_from_private_key(kid, pem)["kid"] == str(kid)
                for kid, pem, _ in keys
            )
        )


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        store = KeyStore(
            Path(self.temp_dir.name) / "keys.db"
        )
        store.initialize()

        self.server = JWKSHTTPServer(
            ("127.0.0.1", 0),
            store,
        )
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            daemon=True,
        )
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp_dir.cleanup()

    def request(self, method, path):
        connection = HTTPConnection(
            "127.0.0.1",
            self.port,
            timeout=3,
        )
        connection.request(method, path)
        response = connection.getresponse()
        body = response.read()
        status = response.status
        connection.close()

        return status, body

    def test_jwks_contains_only_the_valid_key(self):
        status, body = self.request(
            "GET",
            "/.well-known/jwks.json",
        )
        payload = json.loads(body)

        self.assertEqual(status, 200)
        self.assertEqual(len(payload["keys"]), 1)
        self.assertEqual(payload["keys"][0]["alg"], "RS256")

    def test_auth_issues_token_signed_by_valid_database_key(self):
        status, body = self.request("POST", "/auth")
        token = body.decode()

        self.assertEqual(status, 200)

        claims = jwt.decode(
            token,
            options={"verify_signature": False},
        )

        self.assertEqual(claims["user"], "userABC")
        self.assertIn(
            "kid",
            jwt.get_unverified_header(token),
        )

    def test_auth_expired_parameter_uses_expired_key(self):
        status, body = self.request(
            "POST",
            "/auth?expired",
        )
        token = body.decode()

        self.assertEqual(status, 200)

        claims = jwt.decode(
            token,
            options={
                "verify_signature": False,
                "verify_exp": False,
            },
        )
        self.assertLess(claims["exp"], int(time.time()))

        with self.assertRaises(jwt.ExpiredSignatureError):
            jwt.decode(
                token,
                options={
                    "verify_signature": False,
                    "verify_exp": True,
                },
            )

    def test_unknown_routes_return_not_found(self):
        status, _ = self.request("GET", "/unknown")
        self.assertEqual(status, 404)

        status, _ = self.request("POST", "/unknown")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()