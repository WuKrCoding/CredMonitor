import concurrent.futures
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import database
from app import create_app


class AppTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name, "test.db")
        self.config = dict(TESTING=True, DATABASE=self.path, SECRET_KEY=None)
        self.app = self.build()
        self.client = self.app.test_client()
        self.token = self.client.get("/api/csrf").json["csrf_token"]
        self.creds = dict(
            username="test", password="test-password", csrf_token=self.token
        )

    def build(self):
        app = create_app(self.config)
        self.addCleanup(app.extensions["monitor"].close)
        return app

    def sign_in(self):
        with self.client.session_transaction() as s:
            s.update(user_id=42, is_admin=True, username="tester")

    def post(self, path, data):
        return self.client.post(
            "/api/domains" + path, json=data, headers={"X-CSRFToken": self.token}
        )

    def test_registration_and_session(self):
        self.assertEqual(
            self.client.post("/register", data=self.creds).status_code, 302
        )
        with patch("app.generate_password_hash") as hash_fn:
            self.assertIn(
                "注册功能已关闭", self.client.post("/register", data=self.creds).text
            )
            hash_fn.assert_not_called()
        result = self.client.post("/login", data=self.creds)
        self.assertEqual(result.status_code, 302)
        self.assertIn("SameSite=Lax", result.headers["Set-Cookie"])
        self.assertEqual(self.client.get("/").status_code, 200)
        second = self.build().test_client()
        second.set_cookie("session", self.client.get_cookie("session").value)
        self.assertEqual(second.get("/api/domains").status_code, 200)
        self.assertEqual(os.stat(str(self.path) + ".secret").st_mode & 0o777, 0o600)
        self.assertEqual(self.client.get("/logout").status_code, 405)
        token = self.client.get("/api/csrf").json["csrf_token"]
        self.assertEqual(
            self.client.post("/logout", data={"csrf_token": token}).status_code, 302
        )
        self.assertEqual(self.client.get("/api/domains").status_code, 401)

    def test_expiry_csrf_limits_and_caching(self):
        self.assertEqual(self.client.post("/api/domains/check-all").status_code, 401)
        self.sign_in()
        self.assertEqual(self.client.post("/api/domains", json={}).status_code, 400)
        r = self.client.get("/api/domains")
        self.assertIn("no-store", r.headers["Cache-Control"])
        self.assertIn("Cookie", r.headers["Vary"])
        self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])
        for _ in range(15):
            self.assertEqual(
                self.client.post("/login", data=self.creds).status_code, 200
            )
        self.assertEqual(self.client.post("/login", data=self.creds).status_code, 429)

    def test_input_and_order(self):
        self.sign_in()
        for data in (
            [],
            dict(domain_name="   "),
            dict(domain_name="test", port=-2),
            dict(domain_name="a", target_type="ip"),
        ):
            self.assertEqual(self.post("", data).status_code, 400)
        for port in (443, 9443, 10443):
            self.assertEqual(
                self.post("", dict(domain_name="Test.example", port=port)).status_code,
                200,
            )
        self.assertEqual(
            self.post("", dict(domain_name=" TEST.example ")).status_code, 400
        )
        for order in ([1, 2], [1, 2, 2], [1, 2, 7], [True, 2, 3], None):
            self.assertEqual(self.post("/reorder", dict(order=order)).status_code, 400)
        self.assertEqual(self.post("/reorder", dict(order=[3, 1, 2])).status_code, 200)
        self.assertEqual(
            [d["id"] for d in self.client.get("/api/domains").json], [3, 1, 2]
        )
        self.assertEqual(
            self.client.delete(
                "/api/domains/3", headers={"X-CSRFToken": self.token}
            ).status_code,
            200,
        )
        self.assertEqual(self.post("/3/check", {}).status_code, 404)

    def test_results_are_complete_and_consistent(self):
        self.sign_in()
        self.post(
            "", dict(domain_name="test.example", proxy="localhost:1080", port=9443)
        )
        with patch(
            "monitor.check_cert_expiry",
            return_value={"success": True, "status": "valid"},
        ) as probe:
            batch = self.post("/check-all", {}).json["results"][0]
            single = self.post("/1/check", {}).json
            self.assertEqual(batch, single)
            self.assertEqual(batch["port"], 9443)
            self.assertTrue(batch["checked_at"])
            self.assertEqual(probe.call_count, 1)
            with self.client.session_transaction() as s:
                s["is_admin"] = False
            self.assertEqual(
                self.post("", dict(domain_name="new.test")).status_code, 403
            )
            self.assertIsNone(self.post("/check-all", {}).json["results"][0]["proxy"])
            self.assertNotIn('id="addDomainForm"', self.client.get("/").text)

    def test_concurrent_duplicate(self):
        def add(_):
            with self.app.app_context():
                try:
                    return database.insert_domain(
                        dict(
                            domain_name="test.example",
                            target_type="dns",
                            target_value=None,
                            proxy=None,
                            port=443,
                        )
                    )
                except ValueError:
                    return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as workers:
            results = list(workers.map(add, range(4)))
        self.assertEqual(results.count(1), 1)
        self.assertEqual(results.count(None), 3)

    def test_legacy_database(self):
        legacy = Path(self.temp.name, "legacy.db")
        conn = sqlite3.connect(legacy)
        with conn:
            conn.execute(
                "CREATE TABLE domains (id INTEGER PRIMARY KEY, domain_name TEXT,target_type TEXT,target_value TEXT,sort_order INTEGER,created_at TEXT)"
            )
            conn.executemany(
                "INSERT INTO domains VALUES (?, 'Test.example','dns',NULL,1,'2025-01-01')",
                [(1,), (2,)],
            )
        conn.close()
        self.config.update(DATABASE=legacy)
        with self.assertLogs("app", level="WARNING"):
            app = self.build()
        with app.app_context():
            domains = database.get_domains()
            self.assertEqual(len(domains), 2)
            self.assertEqual(domains[0]["port"], 443)
            self.assertIsNone(domains[0]["proxy"])
            with self.assertRaises(ValueError):
                database.insert_domain(
                    dict(
                        domain_name="test.example",
                        target_type="dns",
                        target_value=None,
                        proxy=None,
                        port=443,
                    )
                )
