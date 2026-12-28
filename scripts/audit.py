"""Run the local/CI audit. Only Ruff's safe edits and formatting are automated."""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*cmd, env=None):
    print("+", *cmd, flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True, env=env)


def audit(fix):
    python = sys.executable
    if fix:
        run(python, "-m", "ruff", "check", "--fix", "--no-unsafe-fixes", ".")
        run(python, "-m", "ruff", "format", ".")
    run(python, "-m", "ruff", "check", ".")
    run(python, "-m", "ruff", "format", "--check", ".")
    run("node", "--check", "static/dashboard.js")
    run(python, "-m", "pip", "check")
    with tempfile.TemporaryDirectory() as temp:
        env = {
            **os.environ,
            "DATABASE_PATH": str(Path(temp, "audit.db")),
            "SECRET_KEY": "",
            "CA_BUNDLE": "",
            "ALLOWED_NETWORKS": "",
            "ALLOWED_PORTS": "",
            "PROXY_NETWORKS": "",
            "CHECK_WORKERS": "6",
            "COOKIE_SECURE": "false",
            "BACKGROUND_CHECKS": "false",
        }
        run(python, "-m", "unittest", "discover", "-v", env=env)
        run(python, "-m", "unittest", "-v", "tests.browser", env=env)
    run(
        python,
        "-m",
        "pip_audit",
        "--disable-pip",
        "--require-hashes",
        "-r",
        "requirements.lock",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Apply safe Ruff fixes and formatting before retesting.",
    )
    try:
        audit(parser.parse_args().fix)
    except subprocess.CalledProcessError as exc:
        raise SystemExit(exc.returncode) from None
