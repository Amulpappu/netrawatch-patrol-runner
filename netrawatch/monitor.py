"""Periodic monitoring (requirement p).

Watched domains are re-checked on a schedule. Each check stores a snapshot;
the new snapshot is compared with the previous one and every significant
change raises an alert:

IP / hosting / ASN / country, nameservers, registrar, TLS certificate,
website content (HTML hash), payment gateway, payment identifiers (UPI /
bank accounts), availability (down = takedown worked, back online = comeback),
blacklist status, and newly identified related domains (from Patrol).

Demo mode applies the clearly labelled sample changes in
data/patrol/monitor_changes_sample.json on the second run, so the alert flow
can be shown offline. Live mode re-runs the real passive enrichment.
"""
import csv
import hashlib
import io
import json
import os
import sqlite3
import time
from typing import Callable, Optional

from . import geo
from .enrich import now_ist, tls_info, whois_info
from .patrol_live import is_real_monitor_domain, resolve_domain_passive

BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
SAMPLE_CHANGES = os.path.join(BASE, "patrol", "monitor_changes_sample.json")

FIELDS = {  # field -> (label, severity when it changes)
    "ip": ("Server IP", "High"),
    "as_org": ("Hosting provider", "High"),
    "country": ("Hosting country", "High"),
    "nameservers": ("Nameservers", "High"),
    "mx": ("Mail servers (MX)", "Medium"),
    "registrar": ("Registrar", "High"),
    "cert_serial": ("TLS certificate", "Medium"),
    "cert_issuer": ("Certificate issuer", "Medium"),
    "cert_valid_to": ("Certificate expiry", "Medium"),
    "html_sha256": ("Website content", "Medium"),
    "payment_gateways": ("Payment gateway", "Critical"),
    "upi_ids_page": ("UPI IDs on site", "Critical"),
    "bank_accounts_page": ("Bank accounts on site", "Critical"),
    "available": ("Availability", "High"),
    "blacklist_status": ("Blacklist status", "Medium"),
}


def init(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS watchlist (
        domain TEXT PRIMARY KEY, complaint_id TEXT, reason TEXT, added_by TEXT,
        added_at TEXT, active INTEGER NOT NULL DEFAULT 1, last_checked TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS snapshots (
        id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, taken_at TEXT NOT NULL,
        mode TEXT NOT NULL, data_json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS monitor_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, complaint_id TEXT, field TEXT NOT NULL,
        label TEXT NOT NULL, old_value TEXT, new_value TEXT, severity TEXT NOT NULL, message TEXT NOT NULL,
        detected_at TEXT NOT NULL, mode TEXT NOT NULL, acknowledged_by TEXT DEFAULT '', acknowledged_at TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS monitor_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT, mode TEXT, checked INTEGER, alerts INTEGER);
    """)


def _norm(v):
    if isinstance(v, list):
        return ", ".join(sorted(str(x) for x in v))
    return "" if v is None else str(v)


def snapshot_from_record(rec: dict) -> dict:
    snap = {k: rec.get(k) for k in FIELDS if k in rec}
    snap["available"] = "online" if rec.get("capture_status", "Captured") in ("Captured", None) or "capture_status" not in rec else "offline"
    return snap


def live_passive_snapshot(
    domain: str,
    dns_fn: Optional[Callable[[str], dict]] = None,
    whois_fn: Optional[Callable[[str], dict]] = None,
    tls_fn: Optional[Callable[[str], dict]] = None,
    geo_fn: Optional[Callable[[str], dict]] = None,
) -> dict:
    """Strictly passive snapshot: DNS, WHOIS, plain TLS handshake, and local IP->hosting.
    NEVER loads web pages, screenshots, or submits forms."""
    dns_res = (dns_fn or resolve_domain_passive)(domain) or {}
    resolved = dns_res.get("dns_status") == "OK" and bool(dns_res.get("ip"))
    rec: dict = {
        "dns_status": dns_res.get("dns_status", "DNS resolution failure"),
        "ip": dns_res.get("ip", ""),
        "nameservers": dns_res.get("nameservers", ""),
        "mx": dns_res.get("mx", ""),
    }
    if resolved:
        g = (geo_fn or geo.lookup)(rec["ip"]) or {}
        rec["as_org"] = g.get("as_org", "")
        rec["country"] = g.get("country", "")
        t = (tls_fn or tls_info)(domain) or {}
        rec["cert_serial"] = t.get("cert_serial", "")
        rec["cert_issuer"] = t.get("cert_issuer", "")
        rec["cert_valid_to"] = t.get("cert_valid_to", "")
    w = (whois_fn or whois_info)(domain) or {}
    if w.get("whois_status") == "OK":
        rec["registrar"] = w.get("registrar", "")
        if not rec["nameservers"] and w.get("nameservers"):
            rec["nameservers"] = w["nameservers"]
    snap = {k: rec.get(k) for k in FIELDS if k in rec}
    snap["available"] = "online" if resolved else "offline"
    snap["dns_status"] = rec["dns_status"]
    return snap


def live_snapshot(domain: str, evidence_dir: str = "") -> dict:
    """Backward-compatible alias: always uses passive DNS/WHOIS/TLS/geo checks."""
    return live_passive_snapshot(domain)


def _sample_changes() -> dict:
    if os.path.exists(SAMPLE_CHANGES):
        return json.load(open(SAMPLE_CHANGES, encoding="utf-8"))
    return {}


def audit_hash(
    prev_hash: str,
    complaint_id: str,
    action: str,
    officer_name: str,
    decision: str,
    remarks: str,
    timestamp: str,
    username: str = "",
) -> str:
    payload = json.dumps(
        [prev_hash, complaint_id, action, officer_name, decision, remarks, timestamp, username],
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_audit_entry(
    conn,
    complaint_id: str,
    action: str,
    officer_name: str,
    decision: str,
    remarks: str,
    timestamp: str,
    username: str = "",
) -> None:
    """Append a hash-chained row to audit_log compatible with backend/app.py."""
    prev = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = prev[0] if prev and prev[0] else "GENESIS"
    row_hash = audit_hash(prev_hash, complaint_id, action, officer_name, decision, remarks, timestamp, username)
    conn.execute(
        """
        INSERT INTO audit_log (
            complaint_id, action, officer_name, decision, remarks, timestamp, username, prev_hash, row_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (complaint_id, action, officer_name, decision, remarks, timestamp, username, prev_hash, row_hash),
    )


def is_allowed_live_watch_row(domain: str, reason: str = "", added_by: str = "") -> bool:
    """Only officer-confirmed patrol leads and manually added real domains may be live-checked."""
    if not is_real_monitor_domain(domain):
        return False
    norm_reason = (reason or "").strip().lower()
    norm_by = (added_by or "").strip().lower()
    if norm_reason == "confirmed patrol lead" and norm_by != "system":
        return True
    return bool(norm_by) and norm_by != "system"


def add_to_watchlist(conn, domain: str, complaint_id: str = "", reason: str = "", added_by: str = "system") -> bool:
    dom = domain.lower()
    now = now_ist()
    cur = conn.execute(
        "INSERT OR IGNORE INTO watchlist(domain, complaint_id, reason, added_by, added_at) VALUES (?,?,?,?,?)",
        (dom, complaint_id, reason, added_by, now),
    )
    if cur.rowcount == 0:
        conn.execute(
            """
            UPDATE watchlist
            SET active=1,
                complaint_id=CASE WHEN ? != '' THEN ? ELSE complaint_id END,
                reason=CASE WHEN ? != '' THEN ? ELSE reason END,
                added_by=?,
                added_at=?
            WHERE domain=?
            """,
            (complaint_id, complaint_id, reason, reason, added_by, now, dom),
        )
    return cur.rowcount > 0


def auto_watch(conn, records: list[dict]) -> int:
    """Auto-watch sample/reserved domains (.test, etc.) for offline demo mode only.
    Real domains are NEVER auto-added; they require officer lead confirmation or manual add."""
    n = 0
    for r in records:
        dom = r.get("domain", "")
        if "." not in dom or is_real_monitor_domain(dom):
            continue
        why = ("risk " + r["risk_level"]) if r.get("risk_level") in ("Critical", "High") else \
              "intel: Under Monitoring" if r.get("intel_status") == "Under Monitoring" else \
              "officer confirmed" if r.get("human_verification") == "Confirmed" else ""
        if why and add_to_watchlist(conn, dom, r["complaint_id"], why):
            n += 1
    return n


def cleanup_auto_watched_real_domains(conn, audit: bool = True) -> list[str]:
    """Deactivate any real domains on the active watchlist that were auto-added
    (i.e. neither officer-confirmed patrol leads nor manually added), and write
    a hash-chained audit_log entry."""
    init(conn)
    rows = conn.execute("SELECT domain, reason, added_by FROM watchlist WHERE active=1").fetchall()
    removed: list[str] = []
    for row in rows:
        dom = row[0]
        reason = row[1] if row[1] is not None else ""
        added_by = row[2] if row[2] is not None else ""
        if is_real_monitor_domain(dom) and not is_allowed_live_watch_row(dom, reason, added_by):
            conn.execute("UPDATE watchlist SET active=0 WHERE domain=?", (dom,))
            removed.append(dom)
    removed.sort()
    if removed and audit:
        preview = ", ".join(removed[:20])
        if len(removed) > 20:
            preview += f" (+{len(removed) - 20} more)"
        log_audit_entry(
            conn,
            "-",
            "watchlist_cleanup",
            "System",
            "Removed",
            f"Removed {len(removed)} auto-added real domain(s) from live watchlist: {preview}",
            now_ist(),
            "",
        )
    return removed


def run_monitor(
    conn,
    records: list[dict],
    live: bool = False,
    evidence_dir: str = "output/evidence",
    related_alerts: list[dict] | None = None,
    max_domains: Optional[int] = None,
    max_seconds: Optional[float] = None,
    snapshot_fn: Optional[Callable[[str], dict]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict:
    init(conn)
    mode = "live" if live else "offline demo"
    started = now_ist()
    deadline = (time.monotonic() + max_seconds) if max_seconds is not None else None
    rec_by_domain = {}
    for r in records:
        rec_by_domain.setdefault(r["domain"].lower(), r)
    if live:
        all_watch = conn.execute(
            "SELECT domain, complaint_id, reason, added_by FROM watchlist WHERE active=1 ORDER BY last_checked ASC, domain ASC"
        ).fetchall()
        skipped_reserved = [w[0] for w in all_watch if not is_real_monitor_domain(w[0])]
        watch = [w for w in all_watch if is_allowed_live_watch_row(w[0], w[2], w[3])]
        if max_domains is not None:
            watch = watch[:max_domains]
    else:
        skipped_reserved = []
        watch = conn.execute("SELECT domain, complaint_id FROM watchlist WHERE active=1 ORDER BY domain").fetchall()
    changes = {} if live else _sample_changes()
    new_alerts = []
    checked = 0
    for idx, row in enumerate(watch):
        if deadline is not None and time.monotonic() >= deadline:
            break
        if live and snapshot_fn is None and idx > 0:
            sleep_fn(1.0)
        d, cid = row[0], row[1]
        prev_row = conn.execute("SELECT data_json FROM snapshots WHERE domain=? AND mode=? ORDER BY id DESC LIMIT 1", (d, mode)).fetchone()
        prev = json.loads(prev_row[0]) if prev_row else None
        if live:
            snap = (snapshot_fn or live_passive_snapshot)(d)
        else:
            base = snapshot_from_record(rec_by_domain.get(d, {}))
            snap = dict(prev or base)
            if prev is not None:  # second+ demo run: apply the sample changes once
                snap.update(changes.get(d, {}))
        conn.execute("INSERT INTO snapshots(domain, taken_at, mode, data_json) VALUES (?,?,?,?)",
                     (d, now_ist(), mode, json.dumps(snap, default=str)))
        conn.execute("UPDATE watchlist SET last_checked=? WHERE domain=?", (now_ist(), d))
        checked += 1
        if prev is None:
            continue  # first check = baseline
        for f, (label, sev) in FIELDS.items():
            old, new = _norm(prev.get(f)), _norm(snap.get(f))
            if old == new or (not old and not new):
                continue
            if f == "available":
                if new == "offline":
                    sev, msg = "Info", f"{d}: No longer resolves – possible takedown, verify"
                else:
                    sev, msg = "High", f"{d} came back online after not resolving"
            elif f in ("upi_ids_page", "bank_accounts_page", "payment_gateways"):
                msg = f"{label} changed on {d}: '{old or '—'}' → '{new or '—'}' – update freeze / notice"
            else:
                msg = f"{label} changed on {d}: '{old or '—'}' → '{new or '—'}'"
            new_alerts.append({"domain": d, "complaint_id": cid, "field": f, "label": label, "old_value": old,
                               "new_value": new, "severity": sev, "message": msg})
    # newly identified related domains (from Proactive Patrol)
    watched = {w[0] for w in watch}
    for a in related_alerts or []:
        for sig in a.get("signals", []):
            for w in watched:
                if w in sig.get("detail", "") and a["domain"] != w:
                    seen = conn.execute("SELECT 1 FROM monitor_alerts WHERE domain=? AND field='related_domain' AND new_value=?",
                                        (w, a["domain"])).fetchone()
                    if not seen:
                        new_alerts.append({"domain": w, "complaint_id": "", "field": "related_domain", "label": "New related domain",
                                           "old_value": "", "new_value": a["domain"], "severity": "High",
                                           "message": f"New related domain {a['domain']} found for watched site {w}: {sig['label']}"})
    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Info": 3}
    new_alerts.sort(key=lambda x: sev_rank.get(x["severity"], 9))
    for a in new_alerts:
        conn.execute("""INSERT INTO monitor_alerts(domain, complaint_id, field, label, old_value, new_value, severity,
                        message, detected_at, mode) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                     (a["domain"], a["complaint_id"], a["field"], a["label"], a["old_value"], a["new_value"],
                      a["severity"], a["message"], now_ist(), mode))
    conn.execute("INSERT INTO monitor_runs(started_at, mode, checked, alerts) VALUES (?,?,?,?)",
                 (started, mode, checked, len(new_alerts)))
    conn.commit()
    return {"started_at": started, "mode": mode, "checked": checked, "skipped_reserved": len(skipped_reserved),
            "new_alerts": len(new_alerts), "alerts": new_alerts,
            "note": "Baseline taken on first check; changes are reported from the second check on."
                    + ("" if live else " Demo mode applies sample changes from data/patrol/monitor_changes_sample.json.")}


def list_alerts(conn, only_open: bool = False, mode: Optional[str] = None) -> list[dict]:
    clauses = []
    params: list[str] = []
    if only_open:
        clauses.append("acknowledged_by=''")
    if mode == "live":
        clauses.append("mode='live'")
    elif mode in ("sample", "offline demo"):
        clauses.append("mode='offline demo'")
    sql = "SELECT * FROM monitor_alerts"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY id DESC"
    conn.row_factory = sqlite3.Row
    return [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]


def export_alerts(alerts: list[dict], fmt: str = "csv") -> tuple[bytes, str]:
    cols = ["id", "detected_at", "severity", "domain", "complaint_id", "label", "old_value", "new_value", "message",
            "mode", "acknowledged_by", "acknowledged_at"]
    if fmt == "xlsx":
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
        wb = Workbook(); ws = wb.active; ws.title = "Monitoring Alerts"; ws.append(cols)
        for c in ws[1]:
            c.font, c.fill = Font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="0B2545")
        for a in alerts:
            ws.append([a.get(c, "") for c in cols])
        buf = io.BytesIO(); wb.save(buf)
        return buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    buf = io.StringIO(); w = csv.writer(buf); w.writerow(cols)
    for a in alerts:
        w.writerow([a.get(c, "") for c in cols])
    return buf.getvalue().encode("utf-8"), "text/csv"
