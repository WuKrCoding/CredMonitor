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
            DATA_PERMISSIONS="auto",
            **{name: "" for names in entry.ID_NAMES.values() for name in names},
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
            patch.object(entry, "needs_repair", return_value=True),
            patch.object(entry, "check_storage"),
        ):
            runtime.getenv = os.getenv
            runtime.geteuid.return_value = 0
            with patch.dict(os.environ, APP_UID="1234", APP_GID="1235"):
                entry.initialize()
            prepare.assert_called_once_with(self.root, 1234, 1235)
            sequence = [call.setgroups([]), call.setgid(1235), call.setuid(1234)]
            runtime.assert_has_calls(sequence)

    def test_fallback_and_invalid_configuration(self):
        with patch("os.geteuid", return_value=0), patch.object(Path, "lstat") as info:
            info.return_value.st_uid = 0
            info.return_value.st_gid = 0
            self.assertEqual(
                entry.service_identity(entry.DEFAULT_DB)[:2], (10001, 10001)
            )
            info.return_value.st_uid = 321
            self.assertEqual(entry.service_identity(entry.DEFAULT_DB)[:2], (321, 10001))
        for value in ["0", "-1", "not-an-id", "4294967295"]:
            with patch.dict(os.environ, PUID=value), self.assertRaises(ValueError):
                entry.configured_id("APP_UID")

    def test_aliases_resolve_without_root_access_to_data(self):
        with (
            patch("os.geteuid", return_value=0),
            patch.object(Path, "lstat", side_effect=PermissionError),
        ):
            for user, group in zip(
                entry.ID_NAMES["APP_UID"], entry.ID_NAMES["APP_GID"], strict=True
            ):
                with (
                    self.subTest(user=user),
                    patch.dict(os.environ, {user: "1000", group: "10"}),
                ):
                    self.assertEqual(
                        entry.service_identity(entry.DEFAULT_DB),
                        (1000, 10, user, group),
                    )
            with patch.dict(
                os.environ,
                USER_ID="1000",
                PUID="1000",
                UID="1000",
                GROUP_ID="10",
                PGID="10",
                GID="10",
            ):
                self.assertEqual(
                    entry.service_identity(entry.DEFAULT_DB), (1000, 10, "PUID", "PGID")
                )

    def test_explicit_configuration_takes_priority_and_reports_conflicts(self):
        with (
            patch.dict(os.environ, APP_UID="456", PUID="1000", APP_GID="42", GID="10"),
            patch("os.geteuid", return_value=0),
            patch.object(entry, "log") as log,
        ):
            self.assertEqual(
                entry.service_identity(entry.DEFAULT_DB),
                (456, 42, "APP_UID", "APP_GID"),
            )
            self.assertEqual(log.call_count, 2)

    def test_runtime_user_override_is_explicit(self):
        with (
            patch.dict(os.environ, PUID="1000", PGID="10"),
            patch("os.geteuid", return_value=10001),
            patch("os.getegid", return_value=10001),
            patch.object(entry, "log") as log,
        ):
            self.assertEqual(
                entry.service_identity(entry.DEFAULT_DB)[:2], (10001, 10001)
            )
            self.assertIn("--user", log.call_args.args[0])

    def test_check_only_and_working_mount_never_change_permissions(self):
        with (
            patch.object(entry, "DEFAULT_DB", self.db),
            patch.object(entry, "DATA", self.root),
            patch("os.geteuid", return_value=0),
            patch("os.umask"),
            patch.object(entry, "drop_privileges") as drop,
            patch.object(entry, "needs_repair", return_value=False) as probe,
            patch.object(entry, "prepare_data") as prepare,
            patch.dict(os.environ, PUID="1000", PGID="10"),
        ):
            entry.initialize()
            with patch.dict(os.environ, DATA_PERMISSIONS="check"):
                entry.initialize()
            probe.assert_called_once_with(self.db, 1000, 10)
            prepare.assert_not_called()
            self.assertEqual(drop.call_args_list, [call(1000, 10), call(1000, 10)])
            self.assertEqual(list(self.root.iterdir()), [])

    def test_invalid_mode_fails_closed(self):
        with (
            patch.dict(os.environ, DATA_PERMISSIONS="chekc"),
            patch("os.umask"),
            patch.object(entry, "prepare_data") as prepare,
            self.assertRaises(ValueError),
        ):
            entry.initialize()
        prepare.assert_not_called()

    def test_probe_only_requests_repair_for_access_denials(self):
        with patch.object(entry, "drop_privileges"):
            for error, expected in [
                (PermissionError("access denied"), True),
                (OSError("read-only volume"), False),
                (ValueError("unsupported file"), False),
            ]:
                with (
                    self.subTest(error=error),
                    patch.object(entry, "check_storage", side_effect=error),
                ):
                    self.assertEqual(entry.needs_repair(self.db, 1000, 10), expected)
        with (
            patch("os.fork", return_value=123),
            patch("os.waitpid", return_value=(123, 1 << 8)),
            self.assertRaises(RuntimeError),
        ):
            entry.needs_repair(self.db, 1000, 10)

    def test_external_secret_ignores_local_key_for_probe_and_repair(self):
        key = Path(str(self.db) + ".secret")
        key.write_text("original")
        key.chmod(0o644)
        with self.assertRaises(PermissionError):
            entry.check_storage(self.db, private_key=True)
        with patch.dict(os.environ, SECRET_KEY="x" * 32):
            entry.check_storage(self.db, private_key=True)
            entry.prepare_data(self.root, os.getuid(), os.getgid())
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o644)
        self.assertEqual(key.read_text(), "original")

    def test_all_files_validated_before_ownership_changes(self):
        self.db.touch(mode=0o400)
        self.db.with_suffix(".db.secret").symlink_to(self.root / "elsewhere")
        with self.assertRaises(OSError):
            entry.prepare_data(self.root, os.getuid(), os.getgid())
        self.assertEqual(stat.S_IMODE(self.db.stat().st_mode), 0o400)

    @unittest.skipIf(os.getuid() == 0, "requires unprivileged access checks")
    def test_probe_checks_database_and_sqlite_sidecars(self):
        for suffix in ("", "-wal", "-shm", "-journal", ".secret"):
            path = Path(str(self.db) + suffix)
            path.touch(mode=0o000)
            with (
                self.subTest(suffix=suffix),
                self.assertRaises(PermissionError) as denied,
            ):
                entry.check_storage(self.db)
            self.assertEqual(denied.exception.filename, str(path))
            path.unlink()
        self.assertEqual(list(self.root.iterdir()), [])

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
