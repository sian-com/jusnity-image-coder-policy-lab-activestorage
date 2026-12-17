"""アップロードの記録（SQLite）と、ファイルの保存先（ローカルディスク）。"""
import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .config import DATA_DIR

DB_PATH = DATA_DIR / "lab.db"
STORAGE_DIR = DATA_DIR / "storage"
VARIANT_DIR = DATA_DIR / "variants"

SCHEMA = """
CREATE TABLE IF NOT EXISTS uploads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    filename TEXT NOT NULL,
    storage_key TEXT NOT NULL UNIQUE,
    byte_size INTEGER NOT NULL,
    analyzed INTEGER NOT NULL DEFAULT 0,
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init() -> None:
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    VARIANT_DIR.mkdir(parents=True, exist_ok=True)
    with connect() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)


def ping() -> None:
    with connect() as conn:
        conn.execute("SELECT 1").fetchone()


def _row(r: sqlite3.Row | None) -> dict | None:
    if r is None:
        return None
    d = dict(r)
    d["metadata"] = json.loads(d["metadata"] or "{}")
    d["analyzed"] = bool(d["analyzed"])
    return d


def blob_path(rec: dict) -> Path:
    return STORAGE_DIR / rec["storage_key"]


def create_upload(owner: str, filename: str, data: bytes) -> dict:
    key = secrets.token_hex(16)
    (STORAGE_DIR / key).write_bytes(data)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO uploads (owner, filename, storage_key, byte_size, created_at) VALUES (?, ?, ?, ?, ?)",
            (owner, filename, key, len(data), now),
        )
        new_id = cur.lastrowid
    return get_upload(new_id)


def get_upload(upload_id: int) -> dict | None:
    with connect() as conn:
        return _row(conn.execute("SELECT * FROM uploads WHERE id = ?", (upload_id,)).fetchone())


def get_by_storage_key(key: str) -> dict | None:
    with connect() as conn:
        return _row(conn.execute("SELECT * FROM uploads WHERE storage_key = ?", (key,)).fetchone())


def list_uploads(owner: str | None = None) -> list[dict]:
    with connect() as conn:
        if owner is None:
            rows = conn.execute("SELECT * FROM uploads ORDER BY id").fetchall()
        else:
            rows = conn.execute("SELECT * FROM uploads WHERE owner = ? ORDER BY id", (owner,)).fetchall()
    return [_row(r) for r in rows]


def set_metadata(upload_id: int, metadata: dict) -> dict:
    with connect() as conn:
        conn.execute(
            "UPDATE uploads SET metadata = ?, analyzed = ? WHERE id = ?",
            (json.dumps(metadata, ensure_ascii=False), 1 if metadata else 0, upload_id),
        )
    return get_upload(upload_id)
