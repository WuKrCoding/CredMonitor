"""Choose the service identity and verify SQLite storage before starting Waitress."""

import os
import stat
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

DATA = Path("/data")
DEFAULT_DB = DATA / "credmonitor.db"
DEFAULT_ID = 10001
ID_NAMES = {
    "APP_UID": ("APP_UID", "PUID", "USER_ID", "UID"),
    "APP_GID": ("APP_GID", "PGID", "GROUP_ID", "GID"),
}


def log(message):
    print(f"CredMonitor {message}", file=sys.stderr, flush=True)


def configured_id(name):
    """Use the first non-empty spelling, reporting any conflicting settings."""
    supplied = [
        (key, value) for key in ID_NAMES[name] if (value := os.getenv(key, "").strip())
    ]
    if not supplied:
        return None, None
    key, value = supplied[0]
    if not value.isascii() or not value.isdecimal() or not 0 < int(value) < 2**32 - 1:
        raise ValueError(f"{key} 必须是非零的数字 ID")
    conflicts = [other for other, raw in supplied[1:] if raw != value]
    if conflicts:
        log(f"{key} 与 {', '.join(conflicts)} 不一致，采用 {key}={value}")
    return int(value), key


def service_identity(db):
    uid, uid_source = configured_id("APP_UID")
    gid, gid_source = configured_id("APP_GID")
    if os.geteuid() != 0:
        actual = (os.geteuid(), os.getegid())
        if uid not in (None, actual[0]) or gid not in (None, actual[1]):
            log(
                f"容器已以非 root 用户 {actual[0]}:{actual[1]} 启动，无法切换至配置的 "
                f"{uid or actual[0]}:{gid or actual[1]}，请核对 Docker --user 或平台运行用户"
            )
        return *actual, "Docker user", "Docker user"

    # A NAS may deny root access. Explicit IDs must work without stat'ing the mount.
    if db == DEFAULT_DB and (uid is None or gid is None):
        owner = DATA.lstat()
        if uid is None and owner.st_uid:
            uid, uid_source = owner.st_uid, "/data"
        if gid is None and owner.st_gid:
            gid, gid_source = owner.st_gid, "/data"
    return (
        uid or DEFAULT_ID,
        gid or DEFAULT_ID,
        uid_source or "默认",
        gid_source or "默认",
    )


def storage_files(db):
    for suffix in ("", "-wal", "-shm", "-journal"):
        yield Path(str(db) + suffix), False
    if not os.getenv("SECRET_KEY"):
        yield Path(str(db) + ".secret"), True


def check_file(fd, name):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"{name} 不是独立的普通文件，已停止初始化")
    return info


def prepare_data(directory, uid, gid):
    """Validate all descriptors before modifying any ownership. Never follow links."""
    with ExitStack() as stack:
        root = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        stack.callback(os.close, root)
        updates = []
        for path, secret in storage_files(directory / DEFAULT_DB.name):
            try:
                fd = os.open(
                    path.name, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=root
                )
            except FileNotFoundError:
                continue
            stack.callback(os.close, fd)
            info = check_file(fd, path)
            mode = 0o600 if secret else (info.st_mode & 0o777) | 0o600
            updates.append((path, fd, info, mode))
        info = os.fstat(root)
        updates.append((directory, root, info, stat.S_IMODE(info.st_mode) | 0o700))
        for path, fd, info, required in updates:
            try:
                if (info.st_uid, info.st_gid) != (uid, gid):
                    os.fchown(fd, uid, gid)
                if stat.S_IMODE(os.fstat(fd).st_mode) != required:
                    os.fchmod(fd, required)
            except OSError as exc:
                raise OSError(exc.errno, exc.strerror, path) from exc


def check_storage(db, *, private_key=False):
    """Exercise actual directory and file operations under the service credentials."""
    # SQLite needs to create and remove journal files even with an existing DB.
    with tempfile.NamedTemporaryFile(dir=db.parent, prefix=".credmonitor-check-"):
        pass
    for path, secret in storage_files(db):
        flags = os.O_RDONLY if secret else os.O_RDWR
        try:
            fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            continue
        try:
            info = check_file(fd, path)
            if private_key and secret and stat.S_IMODE(info.st_mode) != 0o600:
                raise PermissionError(f"{path} 权限不是 0600")
        finally:
            os.close(fd)


def drop_privileges(uid, gid):
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)


def needs_repair(db, uid, gid):
    """Probe in a short-lived child so root never needs to regain privileges."""
    pid = os.fork()
    if pid == 0:
        # Only positive access denials should trigger changes on a host mount.
        try:
            drop_privileges(uid, gid)
            try:
                check_storage(db, private_key=True)
            except PermissionError:
                os._exit(os.EX_NOPERM)
        except (OSError, ValueError):
            # Repeat as the final service user to report the original error.
            os._exit(0)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    if code not in (0, os.EX_NOPERM):
        raise RuntimeError("存储权限检查异常终止")
    return code == os.EX_NOPERM


def initialize():
    db = Path(os.getenv("DATABASE_PATH", str(DEFAULT_DB)))
    os.umask(0o077)
    mode = os.getenv("DATA_PERMISSIONS", "auto").strip().lower()
    if mode not in {"auto", "check"}:
        raise ValueError("DATA_PERMISSIONS 只支持 auto 或 check")
    uid, gid, uid_source, gid_source = service_identity(db)
    if os.geteuid() != 0 or db != DEFAULT_DB:
        mode = "check"
    log(
        f"运行身份 UID={uid}（{uid_source}） GID={gid}（{gid_source}），数据权限模式={mode}"
    )
    if os.geteuid() == 0:
        if mode == "auto" and needs_repair(db, uid, gid):
            log(f"正在为 {uid}:{gid} 初始化专用数据目录及数据库文件权限")
            prepare_data(DATA, uid, gid)
        drop_privileges(uid, gid)
    check_storage(db)


def describe_path(path):
    try:
        info = path.lstat()
    except OSError as exc:
        return f"{path} ({exc.strerror})"
    return (
        f"{path} 属主={info.st_uid}:{info.st_gid} 权限={stat.S_IMODE(info.st_mode):04o}"
    )


if __name__ == "__main__":
    try:
        initialize()
    except (OSError, ValueError, RuntimeError) as exc:
        db = Path(os.getenv("DATABASE_PATH", str(DEFAULT_DB)))
        sys.exit(
            f"CredMonitor 数据目录初始化失败（实际 UID={os.geteuid()} GID={os.getegid()}） {exc}。"
            f" {describe_path(db.parent)}，{describe_path(db)}。请核对运行用户、APP_UID/APP_GID 或 "
            "PUID/PGID、挂载读写模式和宿主机 ACL。"
        )
    os.execvp(sys.argv[1], sys.argv[1:])
