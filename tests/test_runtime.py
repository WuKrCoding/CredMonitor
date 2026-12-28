"""Smoke test the same python app.py entry point used in the image."""

import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path


class RuntimeTest(unittest.TestCase):
    def test_waitress_startup(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()
            db = Path(directory, "fresh.db")
            env = dict(
                os.environ,
                DATABASE_PATH=str(db),
                SECRET_KEY="",
                HOST="127.0.0.1",
                PORT=str(port),
                BACKGROUND_CHECKS="true",
            )
            app = Path(__file__).resolve().parents[1] / "app.py"
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with subprocess.Popen(
                [sys.executable, str(app)], cwd=directory, env=env
            ) as process:
                try:
                    for _ in range(100):
                        self.assertIsNone(
                            process.poll(), "Waitress exited before becoming ready"
                        )
                        try:
                            with opener.open(
                                f"http://127.0.0.1:{port}/login", timeout=2
                            ) as response:
                                self.assertEqual(response.status, 200)
                                self.assertIn(b"csrf_token", response.read())
                                self.assertTrue(db.exists())
                                return
                        except urllib.error.URLError:
                            time.sleep(0.05)
                    self.fail("Waitress did not start")
                finally:
                    process.terminate()
                    process.wait(timeout=5)
