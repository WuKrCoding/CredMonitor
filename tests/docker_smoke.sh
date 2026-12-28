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

# Render with only a single ID pair set. An unset lower-priority alias must not
# prevent Compose from loading the non-root override.
for pair in "APP_UID=1000 APP_GID=10" "PUID=1000 PGID=10"; do
  read -r uid_var gid_var <<< "$pair"
  env -u APP_UID -u APP_GID -u PUID -u PGID -u USER_ID -u GROUP_ID -u UID -u GID \
    "$uid_var" "$gid_var" docker compose --env-file /dev/null \
    -f docker-compose.yml -f compose.nonroot.yml config --format json | python3 -c '
import json, sys
service = json.load(sys.stdin)["services"]["credmonitor"]
assert service["user"] == "1000:10"
assert service["environment"]["DATA_PERMISSIONS"] == "check"
assert service["read_only"] and not service.get("cap_add")
assert service["cap_drop"] == ["ALL"]
'
done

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
run_with_init() {
  docker run --detach --name "$name" --mount "$mount" \
    --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN \
    --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID --cap-add SETUID \
    "$@" "$image"
}
run_with_init -e APP_UID=12345 -e APP_GID=12346
check_service 12345:12346
docker restart "$name"
check_service 12345:12346
docker rm -f "$name"

# Switch the same volume to NAS aliases, then keep working group permissions.
run_with_init -e PUID=1000 -e PGID=10 -e USER_ID=1000 -e GROUP_ID=10 -e UID=1000 -e GID=10
check_service 1000:10
docker exec --user 0:0 "$name" sh -ec '
  chown 2345:10 /data /data/credmonitor.db
  chmod 0770 /data
  chmod 0660 /data/credmonitor.db
'
docker restart "$name"
check_service 1000:10
docker rm -f "$name"

docker run --detach --name "$name" --mount "$mount" --user 1000:10 \
  --security-opt no-new-privileges --cap-drop ALL --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777 \
  -e DATA_PERMISSIONS=check -e PUID=1000 -e PGID=10 "$image"
check_service 1000:10
docker exec --user 1000:10 "$name" python -c '
import sqlite3
from pathlib import Path
assert Path("/data").stat().st_uid == 2345
assert Path("/data/credmonitor.db").stat().st_uid == 2345
assert Path("/data/credmonitor.db.secret").read_text() == "k" * 64
assert Path("/data/other.pem").stat().st_uid == 0
with sqlite3.connect("/data/credmonitor.db") as conn:
    assert conn.execute("SELECT value FROM marker").fetchone() == ("preserved",)
    assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
'
