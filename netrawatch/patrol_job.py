"""Scheduled hourly job for Live Proactive Patrol and passive Monitoring.

Usage:
    py -m netrawatch.patrol_job [--db path/to/local.db] [--max-seconds 420]

Uses NETRAWATCH_DATABASE_URL (Supabase Postgres) when set, otherwise a local
SQLite file. Exits non-zero ONLY on database failure; source errors (crt.sh,
DNS, WHOIS) are recorded in patrol_runs.errors_json and the job continues.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import csv
import json
import os
from pathlib import Path
import sys
import yaml

from backend import db
from . import monitor, patrol_live

BASE_DIR = Path(__file__).resolve().parent.parent
RULES_PATH = BASE_DIR / "config" / "scoring_rules.yaml"
INTEL_DB_PATH = BASE_DIR / "data" / "local_intel_db.csv"
DEFAULT_DB_PATH = BASE_DIR / "netrawatch.db"


def _ensure_tables(conn) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS records (
            complaint_id TEXT PRIMARY KEY,
            risk_score REAL NOT NULL,
            risk_level TEXT NOT NULL,
            intel_status TEXT NOT NULL,
            website_type TEXT NOT NULL,
            domain TEXT NOT NULL,
            indicator_type TEXT NOT NULL,
            human_verification TEXT NOT NULL DEFAULT 'Pending',
            decision TEXT NOT NULL DEFAULT '',
            verified_type TEXT NOT NULL DEFAULT '',
            reviewer_remarks TEXT NOT NULL DEFAULT '',
            reviewed_by TEXT NOT NULL DEFAULT '',
            reviewed_at TEXT NOT NULL DEFAULT '',
            data_json TEXT NOT NULL
        )
        """
    )
    patrol_live.init(conn)
    monitor.init(conn)
    db.lock_down(conn)
    conn.commit()


def _load_records(conn) -> list[dict]:
    rows = conn.execute("SELECT data_json FROM records ORDER BY risk_score DESC").fetchall()
    out = []
    for r in rows:
        try:
            out.append(json.loads(r["data_json"]))
        except Exception:
            continue
    return out


def _load_intel() -> list[dict]:
    if not INTEL_DB_PATH.exists():
        return []
    with open(INTEL_DB_PATH, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one passive NetraWatch patrol + monitor cycle")
    parser.add_argument("--db", default=os.environ.get("NETRAWATCH_DB_PATH", str(DEFAULT_DB_PATH)))
    parser.add_argument("--max-seconds", type=int, default=480)
    parser.add_argument("--monitor-seconds", type=int, default=120)
    args = parser.parse_args(argv)

    cfg = yaml.safe_load(open(RULES_PATH, encoding="utf-8"))
    intel_rows = _load_intel()

    in_actions = os.environ.get("GITHUB_ACTIONS", "").strip().lower() == "true"
    if in_actions and not db.IS_PG:
        print(
            "ERROR: Running in GitHub Actions without a Postgres NETRAWATCH_DATABASE_URL. "
            "Check repository secret name and value (expected postgres:// or postgresql://).",
            file=sys.stderr,
        )
        return 1

    try:
        conn = db.connect(args.db)
    except Exception as exc:
        print(f"Database connection failed: {type(exc).__name__}", file=sys.stderr)
        return 1

    if db.IS_PG:
        print("Database: postgres (NETRAWATCH_DATABASE_URL)")
    else:
        print(f"Database: sqlite ({Path(args.db).name})")

    try:
        with closing(conn):
            _ensure_tables(conn)
            records = _load_records(conn)
            patrol_res = patrol_live.run_live_patrol(
                conn,
                cfg,
                intel_rows,
                records,
                mode="scheduled",
                max_seconds=args.max_seconds,
            )
            monitor_res = monitor.run_monitor(
                conn,
                records,
                live=True,
                max_seconds=args.monitor_seconds,
            )
    except Exception as exc:
        print(f"Database or job failure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    ct_st = patrol_res["source_stats"].get("ct", {})
    dns_st = patrol_res["source_stats"].get("dns", {})
    bf_st = patrol_res["source_stats"].get("backfill", {})
    print(
        f"Patrol completed ({patrol_res['started_at']} -> {patrol_res['finished_at']}): "
        f"Backfill={bf_st.get('updated', 0)}/{bf_st.get('checked', 0)} updated "
        f"(rdap={bf_st.get('rdap_calls', 0)}, cache={bf_st.get('cache_hits', 0)}, failed={bf_st.get('failed', 0)}), "
        f"CT={ct_st.get('status')} [{ct_st.get('backend', 'unknown')}] ({ct_st.get('leads_found', 0)} leads), "
        f"DNS={dns_st.get('status')} ({dns_st.get('slice_checked', 0)} checked, {dns_st.get('resolved', 0)} resolved), "
        f"leads={patrol_res['leads_found']} (new={patrol_res['inserted']}, updated={patrol_res['updated']}, reopened={patrol_res['reopened']}), "
        f"errors={len(patrol_res['errors'])}"
    )
    print(
        f"Monitor completed: checked={monitor_res['checked']} real domains, "
        f"skipped_reserved={monitor_res.get('skipped_reserved', 0)}, "
        f"new_alerts={monitor_res['new_alerts']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
