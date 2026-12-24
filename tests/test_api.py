import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import select

from app import database
from app.main import app
from app.models import PasswordHistory, User


class ApiAndAccountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.database_url = f"sqlite:///{Path(cls.temp_dir.name) / 'test.sqlite3'}"
        cls.config_patch = patch.dict(
            os.environ,
            {"SECUREPASS_AUTH_SECRET": "test-only-secret-key-with-at-least-32-bytes", "SECUREPASS_PASSWORD_HISTORY_LIMIT": "2"},
        )
        cls.config_patch.start()
        database.configure_database(cls.database_url)
        cls.client_context = TestClient(app)
        cls.client = cls.client_context.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client_context.__exit__(None, None, None)
        database.engine.dispose()
        cls.config_patch.stop()
        cls.temp_dir.cleanup()

    def setUp(self):
        with database.SessionLocal.begin() as db:
            db.execute(PasswordHistory.__table__.delete())
            db.execute(User.__table__.delete())

    def register(self, username: str, password: str) -> None:
        response = self.client.post("/auth/register", json={"username": username, "password": password})
        self.assertEqual(response.status_code, 201, response.text)

    def login(self, username: str, password: str) -> str:
        response = self.client.post("/auth/login", json={"username": username, "password": password})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["access_token"]

    def change(self, token: str, current: str, new: str):
        return self.client.post(
            "/auth/password",
            json={"current_password": current, "new_password": new},
            headers={"Authorization": f"Bearer {token}"},
        )

    def test_health_analysis_and_generator_remain_available(self):
        password = "NeverReturnThis-Example-927!"
        self.assertEqual(self.client.get("/health").json(), {"status": "ok"})
        response = self.client.post("/analyze", json={"password": password})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(password, response.text)
        self.assertNotIn("password", response.json())
        generated = self.client.post("/generate", json={"length": 24, "exclude_ambiguous": True})
        self.assertEqual(generated.status_code, 200)
        self.assertEqual(len(generated.json()["password"]), 24)

    def test_postgresql_urls_select_psycopg_driver(self):
        engine = database.make_engine("postgresql://test-user:test-password@localhost/test-db")
        try:
            self.assertEqual(engine.url.drivername, "postgresql+psycopg")
        finally:
            engine.dispose()

    def test_registration_login_and_hashes_are_not_exposed(self):
        password = "Account-Password-Unique-938!"
        response = self.client.post("/auth/register", json={"username": "Alice", "password": password})
        self.assertEqual(response.status_code, 201)
        self.assertNotIn(password, response.text)
        self.assertNotIn("password_hash", response.text)

        with database.SessionLocal() as db:
            user = db.scalar(select(User).where(User.username_normalized == "alice"))
            self.assertIsNotNone(user)
            self.assertTrue(user.password_hash.startswith("$argon2id$"))
            self.assertNotIn(password, user.password_hash)

        token = self.login("alice", password)
        account = self.client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(account.status_code, 200)
        self.assertEqual(account.json()["username"], "Alice")
        self.assertNotIn("password_hash", account.text)
        self.assertNotIn("$argon2", account.text)

    def test_duplicate_usernames_and_bad_login_are_generic(self):
        self.register("Alice", "Account-Password-Unique-938!")
        duplicate = self.client.post(
            "/auth/register", json={"username": "alice", "password": "Another-Password-Unique-82!"}
        )
        self.assertEqual(duplicate.status_code, 409)
        bad_login = self.client.post("/auth/login", json={"username": "alice", "password": "Wrong-Password-Long-827!"})
        self.assertEqual(bad_login.status_code, 401)
        self.assertEqual(bad_login.json()["detail"], "Username or password is incorrect.")

    def test_reuse_is_blocked_and_history_is_limited(self):
        passwords = [
            "First-Account-Password-938!",
            "Second-Account-Password-827!",
            "Third-Account-Password-716!",
            "Fourth-Account-Password-605!",
        ]
        self.register("alice", passwords[0])
        token = self.login("alice", passwords[0])
        self.assertEqual(self.change(token, passwords[0], passwords[1]).status_code, 200)

        token = self.login("alice", passwords[1])
        self.assertEqual(self.change(token, passwords[1], passwords[1]).status_code, 409)
        self.assertEqual(self.change(token, passwords[1], passwords[2]).status_code, 200)

        token = self.login("alice", passwords[2])
        self.assertEqual(self.change(token, passwords[2], passwords[3]).status_code, 200)
        self.assertEqual(self.change(self.login("alice", passwords[3]), passwords[3], passwords[1]).status_code, 409)

        with database.SessionLocal() as db:
            user = db.scalar(select(User).where(User.username_normalized == "alice"))
            history = db.scalars(select(PasswordHistory).where(PasswordHistory.user_id == user.id)).all()
            self.assertEqual(len(history), 2)
            self.assertTrue(all(item.password_hash.startswith("$argon2id$") for item in history))
            self.assertNotIn(passwords[0], repr(history))

    def test_password_change_revokes_existing_token_and_users_are_isolated(self):
        first_password = "First-User-Password-938!"
        second_password = "Second-User-Password-827!"
        new_password = "Changed-User-Password-716!"
        self.register("alice", first_password)
        self.register("bob", second_password)
        alice_token = self.login("alice", first_password)
        bob_token = self.login("bob", second_password)
        self.assertEqual(self.change(alice_token, first_password, new_password).status_code, 200)
        self.assertEqual(self.client.get("/auth/me", headers={"Authorization": f"Bearer {alice_token}"}).status_code, 401)
        bob_account = self.client.get("/auth/me", headers={"Authorization": f"Bearer {bob_token}"})
        self.assertEqual(bob_account.status_code, 200)
        self.assertEqual(bob_account.json()["username"], "bob")

    def test_invalid_password_is_rejected_without_reflection(self):
        password = "x" * 1025
        response = self.client.post("/analyze", json={"password": password})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn(password, response.text)

    def test_cors_uses_exact_configured_local_origin(self):
        allowed = self.client.get("/health", headers={"Origin": "http://localhost:8501"})
        denied = self.client.get("/health", headers={"Origin": "https://untrusted.example"})
        self.assertEqual(allowed.headers.get("access-control-allow-origin"), "http://localhost:8501")
        self.assertNotIn("access-control-allow-origin", denied.headers)


if __name__ == "__main__":
    unittest.main()
