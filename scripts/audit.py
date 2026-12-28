"""Run the local/CI audit. Only Ruff's safe edits and formatting are automated."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*cmd, env=None):
    print("+", *cmd, flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True, env=env)


def check_lock():
    """Guard against testing a different runtime from the production image."""

    def pins(filename):
        content = (ROOT / filename).read_text(encoding="utf-8")
        return {
            name.lower(): value
            for name, value in re.findall(
                r"^([A-Za-z0-9._-]+)==(\S+)", content, re.MULTILINE
            )
        }

    direct = pins("requirements.txt")
    locked = pins("requirements.lock")
    if not direct or not direct.items() <= locked.items():
        raise SystemExit(
            "requirements.txt 与 requirements.lock 不一致，请重新生成锁文件"
        )
    for name, expected in locked.items():
        if version(name) != expected:
            raise SystemExit(
                f"{name} 版本与锁文件不一致，预期 {expected}，实际 {version(name)}"
            )
    print(f"运行环境与锁文件的 {len(locked)} 个依赖版本一致", flush=True)


def audit(fix):
    python = sys.executable
    if fix:
        run(python, "-m", "ruff", "check", "--fix", "--no-unsafe-fixes", ".")
        run(python, "-m", "ruff", "format", ".")
    run(python, "-m", "ruff", "check", ".")
    run(python, "-m", "ruff", "format", "--check", ".")
    run("node", "--check", "static/dashboard.js")
    run(python, "-m", "pip", "check")
    check_lock()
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
