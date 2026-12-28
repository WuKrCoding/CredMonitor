"""SQLite initialization and transactions. Existing monitoring records are preserved."""

import sqlite3
from contextlib import contextmanager

from flask import current_app


@contextmanager
def get_db(write=False):
    conn = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            if write:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
    finally:
        conn.close()


# Ignore inactive DNS target fields and keep the existing domain + target + port rule.
IDENTITY = """
    lower(trim(domain_name)), target_type,
    CASE WHEN target_type='dns' THEN '' ELSE lower(trim(coalesce(target_value,''))) END,
    port
"""


def init_db():
    with get_db(write=True) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                salt TEXT NOT NULL,
                is_admin INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS domains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain_name TEXT NOT NULL,
                target_type TEXT DEFAULT 'dns',
                target_value TEXT,
                sort_order INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        columns = {row["name"] for row in db.execute("PRAGMA table_info(domains)")}
        if "port" not in columns:
            db.execute("ALTER TABLE domains ADD COLUMN port INTEGER DEFAULT 443")
        if "proxy" not in columns:
            db.execute("ALTER TABLE domains ADD COLUMN proxy TEXT")
        try:
            db.execute(
                f"CREATE UNIQUE INDEX IF NOT EXISTS domain_identity ON domains ({IDENTITY})"
            )
        except sqlite3.IntegrityError:
            # The same predicate is used under BEGIN IMMEDIATE for all new writes.
            current_app.logger.warning(
                "旧库中有重复配置，已保留全部记录，清理重复后重启以建立唯一索引"
            )


def insert_domain(config):
    key = (
        config["domain_name"],
        config["target_type"],
        config["target_value"] or "",
        config["port"],
    )
    with get_db(write=True) as db:
        if db.execute(
            f"SELECT 1 FROM domains WHERE ({IDENTITY}) = (?,?,?,?)", key
        ).fetchone():
            raise ValueError("该域名配置已存在")
        cur = db.execute(
            """
            INSERT INTO domains (domain_name,target_type,target_value,port,proxy,sort_order)
            SELECT :domain_name,:target_type,:target_value,:port,:proxy,coalesce(max(sort_order),0)+1
            FROM domains
        """,
            config,
        )
        return cur.lastrowid


def get_domains():
    with get_db() as db:
        return [
            dict(row)
            for row in db.execute(
                "SELECT * FROM domains ORDER BY sort_order, created_at DESC, id"
            )
        ]


def reorder(order):
    if not isinstance(order, list) or any(type(i) is not int for i in order):
        raise ValueError("排序必须使用整数 ID 列表")
    with get_db(write=True) as db:
        ids = {row["id"] for row in db.execute("SELECT id FROM domains")}
        if len(order) != len(ids) or set(order) != ids:
            raise ValueError("域名列表已变化或排序不完整，请刷新后重试")
        db.executemany("UPDATE domains SET sort_order=? WHERE id=?", enumerate(order))
