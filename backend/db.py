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
from pathlib import Path

DATABASE_URL = os.environ.get("NETRAWATCH_DATABASE_URL", "").strip()
IS_PG = DATABASE_URL.startswith(("postgres://", "postgresql://"))

if IS_PG:
    import psycopg
    IntegrityError: tuple = (sqlite3.IntegrityError, psycopg.errors.IntegrityError)
else:
    IntegrityError = (sqlite3.IntegrityError,)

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


class _PgConn:
    """The subset of sqlite3.Connection this project uses, on top of psycopg."""

    def __init__(self, url: str):
        # prepare_threshold=None: required by Supabase's transaction pooler (port 6543).
        self._c = psycopg.connect(url, prepare_threshold=None, row_factory=_row_factory, connect_timeout=10)

    row_factory = None  # accepted and ignored (rows are always Row)

    def execute(self, sql: str, params=()):
        cur = self._c.cursor()
        cur.execute(translate(sql), tuple(params) if params else None)
        return cur

    def executemany(self, sql: str, seq):
        cur = self._c.cursor()
        cur.executemany(translate(sql), [tuple(p) for p in seq])
        return cur

    def executescript(self, script: str):
        for stmt in [s.strip() for s in script.split(";") if s.strip()]:
            self.execute(stmt)

    def commit(self):
        self._c.commit()

    def rollback(self):
        self._c.rollback()

    def close(self):
        self._c.close()


def connect(sqlite_path: str | Path):
    """Open a connection: Postgres when configured, else the SQLite file."""
    if IS_PG:
        return _PgConn(DATABASE_URL)
    conn = sqlite3.connect(str(sqlite_path))
    conn.row_factory = sqlite3.Row
    return conn


def lock_down(conn) -> None:
    """Supabase publishes the public schema through its web API (anon/authenticated roles).
    NetraWatch only talks to the database from the backend, so enable row-level security
    with no policies and revoke those roles: the web API then sees nothing."""
    if not IS_PG:
        return
    tables = [r[0] for r in conn.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()").fetchall()]
    roles = {r[0] for r in conn.execute(
        "SELECT rolname FROM pg_roles WHERE rolname IN ('anon', 'authenticated')").fetchall()}
    for t in tables:
        conn.execute(f'ALTER TABLE "{t}" ENABLE ROW LEVEL SECURITY')
        for role in roles:
            conn.execute(f'REVOKE ALL ON TABLE "{t}" FROM {role}')
