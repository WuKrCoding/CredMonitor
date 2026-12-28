import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

import docker_entrypoint as entry


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux image startup")
class DockerDataTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = self.root / "credmonitor.db"
        env = patch.dict(
            os.environ,
            DATABASE_PATH=str(self.db),
            APP_UID="",
            APP_GID="",
            SECRET_KEY="",
        )
        env.start()
        self.addCleanup(env.stop)

    def test_existing_data_kept_and_secret_private(self):
        files = [
            self.root / ("credmonitor.db" + s)
            for s in ("", "-wal", "-shm", "-journal", ".secret")
        ]
        for path in files:
            path.write_bytes(b"keep me")
            path.chmod(0o444)
        unrelated = self.root / "ca.pem"
        unrelated.write_bytes(b"CA")
        unrelated.chmod(0o400)
        self.root.chmod(0o500)
        for _ in range(2):
            entry.prepare_data(self.root, os.getuid(), os.getgid())
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(files[-1].stat().st_mode), 0o600)
        for path in files:
            self.assertEqual(path.read_bytes(), b"keep me")
            self.assertEqual(path.stat().st_mode & 0o600, 0o600)
        self.assertEqual(stat.S_IMODE(unrelated.stat().st_mode), 0o400)

    def test_links_rejected(self):
        original = self.root / "other"
        original.write_bytes(b"test")
        original.chmod(0o400)
        for link in [self.db.symlink_to, self.db.hardlink_to]:
            link(original)
            with self.assertRaises((OSError, ValueError)):
                entry.prepare_data(self.root, os.getuid(), os.getgid())
            self.db.unlink()
            self.assertEqual(stat.S_IMODE(original.stat().st_mode), 0o400)

    def test_root_initialization_drops_privileges_in_order(self):
        with (
            patch.object(entry, "DATA", self.root),
            patch.object(entry, "DEFAULT_DB", self.db),
            patch.object(entry, "os") as runtime,
            patch.object(entry, "prepare_data") as prepare,
        ):
            runtime.getenv = os.getenv
            runtime.geteuid.return_value = 0
            with patch.dict(os.environ, APP_UID="1234", APP_GID="1235"):
                entry.initialize()
            prepare.assert_called_once_with(self.root, 1234, 1235)
            sequence = [call.setgroups([]), call.setgid(1235), call.setuid(1234)]
            runtime.assert_has_calls(sequence)

    def test_default_identity_and_invalid_configuration(self):
        self.assertEqual(entry.runtime_id("APP_UID", 0), 10001)
        self.assertEqual(entry.runtime_id("APP_UID", 1234), 1234)
        for value in ["0", "-1", "not-an-id", "4294967295"]:
            with patch.dict(os.environ, APP_UID=value), self.assertRaises(ValueError):
                entry.runtime_id("APP_UID", 1234)

    @unittest.skipIf(os.getuid() == 0, "simulates --user without root privileges")
    def test_forced_user_cannot_silently_use_an_empty_database(self):
        self.root.chmod(0o000)
        try:
            process = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    entry.__file__,
                    sys.executable,
                    "-c",
                    "print('launched')",
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
        finally:
            self.root.chmod(0o700)
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("APP_UID", process.stderr)
        self.assertNotIn("Traceback", process.stderr)
        self.assertFalse(self.db.exists())
