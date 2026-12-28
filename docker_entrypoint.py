"""Prepare the dedicated Docker data mount, then run the application without root."""

import os
import stat
import sys
from pathlib import Path

DATA = Path("/data")
DEFAULT_DB = DATA / "credmonitor.db"
DEFAULT_ID = 10001


def runtime_id(name, owner):
    value = os.getenv(name)
    if not value:
        return owner or DEFAULT_ID
    if not value.isascii() or not value.isdecimal() or not 0 < int(value) < 2**32 - 1:
        raise ValueError(f"{name} 必须是非零的数字 ID")
    return int(value)


def grant_owner(fd, uid, gid, *, directory=False, secret=False):
    info = os.fstat(fd)
    if not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise ValueError("拒绝更改非普通文件或有多个硬链接的文件")
    if (info.st_uid, info.st_gid) != (uid, gid):
        os.fchown(fd, uid, gid)
    mode = stat.S_IMODE(info.st_mode)
    required = 0o600 if secret else (mode & 0o777) | (0o700 if directory else 0o600)
    if mode != required:
        os.fchmod(fd, required)


def prepare_data(directory, uid, gid):
    """Only address known entries relative to an open, non-symlink directory."""
    root = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        for suffix in ("", "-wal", "-shm", "-journal", ".secret"):
            if suffix == ".secret" and os.getenv("SECRET_KEY"):
                continue
            name = DEFAULT_DB.name + suffix
            try:
                fd = os.open(
                    name, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=root
                )
            except FileNotFoundError:
                continue
            try:
                grant_owner(fd, uid, gid, secret=suffix == ".secret")
            finally:
                os.close(fd)
        grant_owner(root, uid, gid, directory=True)
    finally:
        os.close(root)


def initialize():
    db = Path(os.getenv("DATABASE_PATH", str(DEFAULT_DB)))
    os.umask(0o077)
    if os.geteuid() == 0:
        managed = db == DEFAULT_DB
        owner = DATA.lstat() if managed else None
        uid = runtime_id("APP_UID", owner.st_uid if owner else DEFAULT_ID)
        gid = runtime_id("APP_GID", owner.st_gid if owner else DEFAULT_ID)
        if managed:
            prepare_data(DATA, uid, gid)
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    # docker run --user skips privileged initialization. Check as the real service user.
    if not os.access(db.parent, os.W_OK | os.X_OK):
        raise PermissionError(f"无法写入或进入目录 {db.parent}")
    for path in [db, Path(str(db) + ".secret")]:
        if path != db and os.getenv("SECRET_KEY"):
            continue
        if path.exists() and not os.access(
            path, os.R_OK | (os.W_OK if path == db else 0)
        ):
            raise PermissionError(f"无法访问 {path}")


if __name__ == "__main__":
    try:
        initialize()
    except (OSError, ValueError) as exc:
        sys.exit(
            f"CredMonitor 数据目录初始化失败（UID={os.geteuid()} GID={os.getegid()}）"
            f" {exc}。请检查数据卷是否可写、APP_UID/APP_GID、宿主机权限和挂载策略。"
        )
    os.execvp(sys.argv[1], sys.argv[1:])
