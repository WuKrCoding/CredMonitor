#!/usr/bin/env bash
# Exercise the exact image with a fresh filesystem and a restrictive legacy bind.
set -euo pipefail
image=${1:?expected local image name}
name="credmonitor-smoke-$$"
legacy=$(mktemp -d)
mount="type=bind,source=$legacy,target=/data"
runner="$(id -u):$(id -g)"

cleanup() {
  docker logs "$name" 2>/dev/null || true
  docker rm -f "$name" >/dev/null 2>&1 || true
  # Only the disposable directory created above is mounted for cleanup.
  docker run --rm --user 0:0 --mount "$mount" --entrypoint chown "$image" "$runner" /data
  rm -rf -- "$legacy"
}
trap cleanup EXIT

check_service() {
  local expected=$1
  for _ in {1..20}; do
    if docker exec --user "$expected" "$name" python -c \
      "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:5000/login', timeout=2).status == 200" 2>/dev/null; then
      docker exec --user "$expected" "$name" python -c '
import os
from pathlib import Path
status = dict(line.split(":", 1) for line in Path("/proc/1/status").read_text().splitlines())
assert os.getuid() != 0
assert set(map(int, status["Uid"].split())) == {os.getuid()}
assert set(map(int, status["Gid"].split())) == {os.getgid()}
assert int(status["CapEff"], 16) == 0
assert Path("/data/credmonitor.db.secret").stat().st_mode & 0o777 == 0o600
'
      return 0
    fi
    sleep 1
  done
  return 1
}

docker run --detach --name "$name" "$image"
check_service 10001:10001
docker rm -f "$name"

docker run --rm --mount "$mount" --user 0:0 --entrypoint python "$image" -c '
import sqlite3
from pathlib import Path
root = Path("/data")
root.chmod(0o700)
db = root / "credmonitor.db"
with sqlite3.connect(db) as conn:
    conn.execute("CREATE TABLE marker(value TEXT)")
    conn.execute("INSERT INTO marker VALUES (?)", ("preserved",))
db.chmod(0o600)
secret = root / "credmonitor.db.secret"
secret.write_text("k" * 64)
secret.chmod(0o600)
(root / "other.pem").touch()
'
docker run --detach --name "$name" --mount "$mount" \
  --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN \
  --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID --cap-add SETUID \
  -e APP_UID=12345 -e APP_GID=12346 "$image"
check_service 12345:12346
docker restart "$name"
check_service 12345:12346
docker exec --user 12345:12346 "$name" python -c '
import sqlite3
from pathlib import Path
assert Path("/data/credmonitor.db.secret").read_text() == "k" * 64
assert Path("/data/other.pem").stat().st_uid == 0
with sqlite3.connect("/data/credmonitor.db") as conn:
    assert conn.execute("SELECT value FROM marker").fetchone() == ("preserved",)
    assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
'
