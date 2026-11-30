import json
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path

import os
import jwt

with tempfile.TemporaryDirectory() as _key_dir:
    os.environ.setdefault("NOT_MY_KEY", "0123456789abcdef0123456789abcdef")

from main import JWKSHTTPServer, KeyStore, RateLimiter, encrypt_private_key, decrypt_private_key


class KeyStoreTests(unittest.TestCase):
    def setUp(self):
        os.environ.setdefault("NOT_MY_KEY", "0123456789abcdef0123456789abcdef")
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "keys.db"
        self.store = KeyStore(self.db_path)
        self.store.initialize()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_initialization_creates_all_schemas(self):
        with closing(sqlite3.connect(self.db_path)) as connection:
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertIn("keys", tables)
            self.assertIn("users", tables)
            self.assertIn("auth_logs", tables)

    def test_private_key_is_encrypted_in_database(self):
        plaintext = b"private key test material"
        encrypted = encrypt_private_key(plaintext)
        self.assertEqual(decrypt_private_key(encrypted), plaintext)
        self.assertNotEqual(encrypted, plaintext)

        with closing(sqlite3.connect(self.db_path)) as connection:
            stored = connection.execute("SELECT key FROM keys LIMIT 1").fetchone()[0]
            self.assertIsInstance(stored, bytes)
            self.assertNotEqual(stored, plaintext)

    def test_register_and_authenticate_user(self):
        password, user_id = self.store.register_user("alice", "alice@example.com")
        self.assertTrue(password)
        self.assertIsNotNone(user_id)
        self.assertEqual(self.store.authenticate_user("alice", password), user_id)
        self.assertIsNone(self.store.authenticate_user("alice", "wrong-password"))

    def test_auth_log(self):
        _, user_id = self.store.register_user("bob", None)
        self.store.log_auth("127.0.0.1", user_id)
        with closing(sqlite3.connect(self.db_path)) as connection:
            row = connection.execute("SELECT request_ip, user_id FROM auth_logs").fetchone()
        self.assertEqual(row, ("127.0.0.1", user_id))


class EndpointTests(unittest.TestCase):
    def setUp(self):
        os.environ.setdefault("NOT_MY_KEY", "0123456789abcdef0123456789abcdef")
        self.temp_dir = tempfile.TemporaryDirectory()
        store = KeyStore(Path(self.temp_dir.name) / "keys.db")
        store.initialize()
        self.server = JWKSHTTPServer(("127.0.0.1", 0), store, RateLimiter(limit=100))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp_dir.cleanup()

    def request(self, method, path, payload=None):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        body = None
        headers = {}
        if payload is not None:
            body = json.dumps(payload)
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read()
        status = response.status
        connection.close()
        return status, data

    def test_jwks_and_register_and_auth(self):
        status, body = self.request("GET", "/.well-known/jwks.json")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["keys"])

        status, body = self.request("POST", "/register", {"username": "carol", "email": "carol@example.com"})
        self.assertIn(status, (200, 201))
        password = json.loads(body)["password"]

        status, body = self.request("POST", "/auth", {"username": "carol", "password": password})
        self.assertEqual(status, 200)
        token = body.decode()
        self.assertIn("kid", jwt.get_unverified_header(token))

        with closing(sqlite3.connect(self.server.key_store.path)) as connection:
            count = connection.execute("SELECT COUNT(*) FROM auth_logs").fetchone()[0]
        self.assertEqual(count, 1)

    def test_failed_auth_not_logged(self):
        status, _ = self.request("POST", "/auth", {"username": "nobody", "password": "bad"})
        self.assertEqual(status, 401)
        with closing(sqlite3.connect(self.server.key_store.path)) as connection:
            count = connection.execute("SELECT COUNT(*) FROM auth_logs").fetchone()[0]
        self.assertEqual(count, 0)

    def test_rate_limit_returns_429(self):
        self.server.rate_limiter = RateLimiter(limit=1)
        password, _ = self.server.key_store.register_user("limited", None)
        status, _ = self.request("POST", "/auth", {"username": "limited", "password": password})
        self.assertEqual(status, 200)
        status, _ = self.request("POST", "/auth", {"username": "limited", "password": password})
        self.assertEqual(status, 429)


if __name__ == "__main__":
    unittest.main()
