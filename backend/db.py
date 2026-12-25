"""One database layer for both setups.

* On a laptop (default): a local SQLite file, exactly as before.
* Online (Vercel): Postgres (Supabase) when NETRAWATCH_DATABASE_URL is set, so every
  server instance shares the same data (uploads, reviews, alerts, audit log).

The rest of the code keeps its sqlite-style calls (`?` placeholders, INSERT OR IGNORE/REPLACE,
`row["col"]` and `row[0]`); this module translates them for Postgres.
"""
from __future__ import annotations

import os
import re
import sqlite3
import threading
from pathlib import Path

DATABASE_URL = os.environ.get("NETRAWATCH_DATABASE_URL", "").strip()
IS_PG = DATABASE_URL.startswith(("postgres://", "postgresql://"))

if IS_PG:
    import psycopg
    IntegrityError: tuple = (sqlite3.IntegrityError, psycopg.errors.IntegrityError)
    _RETRYABLE_PG_ERRORS: tuple = (psycopg.OperationalError, psycopg.InterfaceError)
else:
    psycopg = None  # type: ignore[assignment]
    IntegrityError = (sqlite3.IntegrityError,)
    _RETRYABLE_PG_ERRORS = ()

_PG_LOCK = threading.RLock()
_PG_CONN = None
_PG_URL = ""
_PG_DEPTH = 0

# Primary keys used to turn "INSERT OR REPLACE" into "ON CONFLICT ... DO UPDATE".
_PK = {"records": ["complaint_id"], "watchlist": ["domain"], "users": ["username"], "app_meta": ["key"], "patrol_leads": ["domain"], "ip_rdap_cache": ["ip"], "domain_reputation_cache": ["domain", "source"]}


class Row(dict):
    """dict that also allows row[0], like sqlite3.Row."""

    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


def _row_factory(cursor):
    names = [d.name for d in cursor.description] if cursor.description else []

    def make(values):
        return Row(zip(names, values))
    return make


_PRAGMA = re.compile(r"^\s*PRAGMA\s+table_info\((\w+)\)\s*$", re.I)
_REPLACE = re.compile(r"INSERT\s+OR\s+REPLACE\s+INTO\s+(\w+)\s*\(([^)]*)\)", re.I | re.S)
_IGNORE = re.compile(r"INSERT\s+OR\s+IGNORE\s+INTO", re.I)


def translate(sql: str) -> str:
    """sqlite SQL → Postgres SQL (only the features this project uses)."""
    m = _PRAGMA.match(sql)
    if m:
        return ("SELECT column_name AS name FROM information_schema.columns "
                f"WHERE table_schema = current_schema() AND table_name = '{m.group(1).lower()}'")
    out = sql.replace("%", "%%")
    out = re.sub(r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT", "BIGSERIAL PRIMARY KEY", out, flags=re.I)
    m = _REPLACE.search(out)
    if m:
        table, cols = m.group(1).lower(), [c.strip() for c in m.group(2).split(",") if c.strip()]
        pk = _PK[table]
        sets = ", ".join(f"{c} = EXCLUDED.{c}" for c in cols if c not in pk)
        out = _REPLACE.sub(lambda mm: f"INSERT INTO {mm.group(1)} ({mm.group(2)})", out, count=1)
        out = out.rstrip().rstrip(";") + f" ON CONFLICT ({', '.join(pk)}) DO UPDATE SET {sets}"
    elif _IGNORE.search(out):
        out = _IGNORE.sub("INSERT INTO", out, count=1).rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
    return out.replace("?", "%s")


def _open_pg_raw(url: str):
    # prepare_threshold=None: required by Supabase's transaction pooler (port 6543).
    return psycopg.connect(url, prepare_threshold=None, row_factory=_row_factory, connect_timeout=10)


def _ensure_shared_pg(url: str):
    global _PG_CONN, _PG_URL
    need_new = _PG_CONN is None or _PG_URL != url
    if not need_new:
        if getattr(_PG_CONN, "closed", False) or getattr(_PG_CONN, "broken", False):
            need_new = True
    if need_new:
        if _PG_CONN is not None:
            try:
                _PG_CONN.close()
            except Exception:
                pass
        _PG_CONN = _open_pg_raw(url)
        _PG_URL = url
    return _PG_CONN


def _reset_shared_pg() -> None:
    global _PG_CONN, _PG_URL
    if _PG_CONN is not None:
        try:
            _PG_CONN.close()
        except Exception:
            pass
    _PG_CONN = None
    _PG_URL = ""


def close_shared_pg() -> None:
    """Force-close the shared Postgres connection (used on shutdown or tests)."""
    with _PG_LOCK:
        _reset_shared_pg()


class _PgConn:
    """Thread-safe checkout handle over a single reused psycopg connection per process."""

    def __init__(self, url: str):
        global _PG_DEPTH
        self._url = url
        self._released = False
        _PG_LOCK.acquire()
        try:
            _ensure_shared_pg(url)
            _PG_DEPTH += 1
        except Exception:
            _PG_LOCK.release()
            raise

    row_factory = None  # accepted and ignored (rows are always Row)

    def _run_with_retry(self, op):
        raw = _ensure_shared_pg(self._url)
        try:
            return op(raw)
        except Exception as exc:
            if _RETRYABLE_PG_ERRORS and isinstance(exc, _RETRYABLE_PG_ERRORS):
                _reset_shared_pg()
                raw = _ensure_shared_pg(self._url)
                return op(raw)
            try:
                if not getattr(raw, "closed", False) and not getattr(raw, "broken", False):
                    raw.rollback()
            except Exception:
                pass
            raise

    def execute(self, sql: str, params=()):
        translated = translate(sql)
        p = tuple(params) if params else None

        def _op(raw):
            cur = raw.cursor()
            cur.execute(translated, p)
            return cur

        return self._run_with_retry(_op)

    def executemany(self, sql: str, seq):
        translated = translate(sql)
        items = [tuple(p) for p in seq]

        def _op(raw):
            cur = raw.cursor()
            cur.executemany(translated, items)
            return cur

        return self._run_with_retry(_op)

    def executescript(self, script: str):
        for stmt in [s.strip() for s in script.split(";") if s.strip()]:
            self.execute(stmt)

    def commit(self):
        raw = _ensure_shared_pg(self._url)
        raw.commit()

    def rollback(self):
        raw = _PG_CONN
        if raw is not None and not getattr(raw, "closed", False) and not getattr(raw, "broken", False):
            raw.rollback()

    def close(self):
        global _PG_DEPTH
        if self._released:
            return
        self._released = True
        try:
            _PG_DEPTH = max(0, _PG_DEPTH - 1)
            if _PG_DEPTH == 0 and _PG_CONN is not None:
                try:
                    info = getattr(_PG_CONN, "info", None)
                    tx_status = getattr(info, "transaction_status", None) if info is not None else None
                    # Reset any uncommitted read/error transaction so pooler sees IDLE.
                    if not getattr(_PG_CONN, "closed", False) and not getattr(_PG_CONN, "broken", False):
                        if tx_status is None or int(tx_status) != 0:
                            _PG_CONN.rollback()
                except Exception:
                    _reset_shared_pg()
        finally:
            _PG_LOCK.release()


def connect(sqlite_path: str | Path):
    """Open a connection: reused Postgres handle when configured, else the SQLite file."""
    if IS_PG:
        return _PgConn(DATABASE_URL)
    conn = sqlite3.connect(str(sqlite_path))
    conn.row_factory = sqlite3.Row
    return conn


def lock_down(conn) -> None:
    """Supabase publishes the public schema through its web API (anon/authenticated roles).
    Only enable RLS and revoke access on tables that do not already have row security,
    using a short lock_timeout so normal requests never deadlock or block."""
    if not IS_PG:
        return
    tables = [r[0] for r in conn.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() AND NOT rowsecurity").fetchall()]
    if not tables:
        return
    roles = {r[0] for r in conn.execute(
        "SELECT rolname FROM pg_roles WHERE rolname IN ('anon', 'authenticated')").fetchall()}
    conn.execute("SET LOCAL lock_timeout = '3s'")
    for t in tables:
        conn.execute(f'ALTER TABLE "{t}" ENABLE ROW LEVEL SECURITY')
        for role in roles:
            conn.execute(f'REVOKE ALL ON TABLE "{t}" FROM {role}')
