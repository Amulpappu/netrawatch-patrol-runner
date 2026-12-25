"""Live passive Proactive Patrol engine.

Uses ONLY public, passive infrastructure metadata:
- Certificate Transparency logs (crt.sh)
- DNS resolution (A / AAAA / NS / MX)
- WHOIS registrar / creation date (only for domains that resolve)
- Local IP -> ASN/hosting lookup (DB-IP Lite if present)

NEVER loads web pages, takes screenshots, or submits forms on real domains.
Every automated finding defaults to "Unverified lead" with neutral wording.
Only an authorised officer can mark a lead "Confirmed suspicious" or "Dismissed".
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import datetime as dt
from difflib import SequenceMatcher
import ipaddress
import json
import os
import re
import socket
import time
from typing import Callable, Optional
import urllib.error
import urllib.parse
import urllib.request

from .correlator import label_of, skeleton
from .enrich import IST, now_ist, whois_info
from . import geo
from .patrol import HOMO, _brands, _is_cdn, _official, _tokens, look_alike_candidates
from .scoring import FLAGGED_STATUSES

RESERVED_SUFFIXES = (".test", ".example", ".invalid", ".localhost", ".local", ".internal")
RESERVED_EXACT = {"localhost", "example.com", "example.net", "example.org"}
GENERIC_NS_KEYWORDS = (
    "cloudflare", "awsdns", "domaincontrol", "hostinger", "namecheap",
    "googledomains", "azure-dns", "dns-parking", "registrar-servers",
    "nsone", "ultradns", "akam", "fastly", "netlify", "vercel-dns",
)
VALID_LEAD_STATUSES = ("Unverified lead", "Confirmed suspicious", "Dismissed")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_USER_AGENT = "NetraWatch-Passive-Patrol/1.0"
_STALE_CURSOR_HOURS = 24
_DEFAULT_SLICE_SIZE = 1500
_DEFAULT_CT_DELAY = 5.0
_DEFAULT_DNS_WORKERS = 20
_DEFAULT_WHOIS_DELAY = 1.0


# ------------------------------------------------------------ domain validation
def clean_domain(raw: str) -> str:
    d = (raw or "").strip().lower()
    if d.startswith("*."):
        d = d[2:]
    if d.startswith("www."):
        d = d[4:]
    return d.rstrip(".")


def is_ip_address(value: str) -> bool:
    s = (value or "").strip().strip("[]")
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_valid_hostname(domain: str) -> bool:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or "://" in d or "/" in d or ":" in d or " " in d:
        return False
    if is_ip_address(d):
        return False
    return bool(_HOSTNAME_RE.match(d))


def is_reserved_domain(domain: str) -> bool:
    d = clean_domain(domain)
    if not d:
        return True
    if d in RESERVED_EXACT or d.endswith(RESERVED_SUFFIXES):
        return True
    for base in ("example.com", "example.net", "example.org"):
        if d == base or d.endswith("." + base):
            return True
    return False


def is_official_domain(domain: str, official_domains: set[str] | list[str]) -> bool:
    d = clean_domain(domain)
    if not d:
        return False
    for off in official_domains:
        o = clean_domain(off)
        if o and (d == o or d.endswith("." + o)):
            return True
    return False


def is_real_monitor_domain(domain: str) -> bool:
    d = clean_domain(domain)
    return is_valid_hostname(d) and not is_reserved_domain(d)


def validate_manual_watch_domain(
    raw: str, official_domains: set[str] | list[str]
) -> tuple[str, Optional[str]]:
    """Return (normalised_domain, error_message_or_None)."""
    stripped = (raw or "").strip().lower()
    if not stripped:
        return "", "Domain is required."
    if "://" in stripped or "/" in stripped or ":" in stripped or " " in stripped:
        return stripped, "Enter a bare hostname only (no http://, path, port, or spaces)."
    if is_ip_address(stripped):
        return stripped, "IP addresses cannot be added directly; enter a domain name."
    norm = stripped.removeprefix("www.").rstrip(".")
    if not is_valid_hostname(norm):
        return norm, "Enter a valid domain name (e.g. suspicious-site.in)."
    if is_reserved_domain(norm):
        return norm, "Reserved or sample domains (.test, .example, example.com/net/org, localhost) cannot be live-monitored."
    if is_official_domain(norm, official_domains):
        return norm, "Official brand or government domains are excluded from monitoring."
    return norm, None


def _is_generic_ns(ns: str) -> bool:
    low = (ns or "").lower()
    return any(k in low for k in GENERIC_NS_KEYWORDS)


def _norm_ns(ns_val) -> list[str]:
    if not ns_val:
        return []
    if isinstance(ns_val, (list, tuple, set)):
        items = [str(x) for x in ns_val]
    else:
        items = str(ns_val).split(",")
    return sorted({x.strip().lower().rstrip(".") for x in items if x.strip()})


# --------------------------------------------------------------- schema & meta
def init(conn) -> None:
    """Create live patrol tables (works on SQLite and Postgres)."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS app_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS patrol_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL DEFAULT '',
            mode TEXT NOT NULL,
            source_stats_json TEXT NOT NULL DEFAULT '{}',
            errors_json TEXT NOT NULL DEFAULT '[]'
        );
        CREATE TABLE IF NOT EXISTS ip_rdap_cache (
            ip TEXT PRIMARY KEY,
            hosting TEXT NOT NULL DEFAULT '',
            org TEXT NOT NULL DEFAULT '',
            country TEXT NOT NULL DEFAULT '',
            fetched_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS domain_reputation_cache (
            domain TEXT NOT NULL,
            source TEXT NOT NULL,
            result_json TEXT NOT NULL DEFAULT '{}',
            fetched_at REAL NOT NULL,
            PRIMARY KEY (domain, source)
        );
        CREATE TABLE IF NOT EXISTS patrol_leads (
            domain TEXT PRIMARY KEY,
            brand TEXT NOT NULL DEFAULT '',
            signals_json TEXT NOT NULL DEFAULT '[]',
            reasons_json TEXT NOT NULL DEFAULT '[]',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            ip TEXT NOT NULL DEFAULT '',
            asn TEXT NOT NULL DEFAULT '',
            registrar TEXT NOT NULL DEFAULT '',
            created_on TEXT NOT NULL DEFAULT '',
            nameservers TEXT NOT NULL DEFAULT '',
            mx TEXT NOT NULL DEFAULT '',
            cname TEXT NOT NULL DEFAULT '',
            score_breakdown_json TEXT NOT NULL DEFAULT '[]',
            badges_json TEXT NOT NULL DEFAULT '[]',
            reputation_json TEXT NOT NULL DEFAULT '{}',
            status TEXT NOT NULL DEFAULT 'Unverified lead',
            status_by TEXT NOT NULL DEFAULT '',
            status_at TEXT NOT NULL DEFAULT '',
            status_note TEXT NOT NULL DEFAULT '',
            score REAL NOT NULL DEFAULT 0
        );
        """
    )
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(patrol_leads)").fetchall()}
    for col, default in (
        ("nameservers", "''"),
        ("mx", "''"),
        ("status_note", "''"),
        ("cname", "''"),
        ("score_breakdown_json", "'[]'"),
        ("badges_json", "'[]'"),
        ("reputation_json", "'{}'"),
    ):
        if col not in cols:
            conn.execute(f"ALTER TABLE patrol_leads ADD COLUMN {col} TEXT NOT NULL DEFAULT {default}")


def get_meta(conn, key: str) -> str:
    row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else ""


def set_meta(conn, key: str, value: str) -> None:
    conn.execute("INSERT OR REPLACE INTO app_meta (key, value) VALUES (?, ?)", (key, value))


# ------------------------------------------------------------- time formatting
def parse_ist_timestamp(ts_str: str) -> Optional[dt.datetime]:
    if not ts_str:
        return None
    s = ts_str.replace(" IST", "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return dt.datetime.strptime(s, fmt).replace(tzinfo=IST)
        except ValueError:
            continue
    return None


def format_hhmm_ist(ts_str: str) -> str:
    parsed = parse_ist_timestamp(ts_str)
    return parsed.strftime("%H:%M IST") if parsed else ""


def next_hourly_ist(now_dt: Optional[dt.datetime] = None, minute: int = 17) -> str:
    """Return next scheduled runner slot (~HH:MM IST) for the 30-minute public runner cadence."""
    cur = (now_dt or dt.datetime.now(IST)).astimezone(IST)
    if cur.minute < 30:
        target = cur.replace(minute=30, second=0, microsecond=0)
    else:
        target = (cur + dt.timedelta(hours=1)).replace(minute=0, second=0, microsecond=0)
    return f"~{target.strftime('%H:%M')} IST"


# Country centroids (ISO-2 -> name, lat, lon) for RDAP country-only fallback plotting.
_COUNTRY_COORDS: dict[str, tuple[str, float, float]] = {
    "US": ("United States", 39.8, -98.6),
    "IN": ("India", 20.6, 78.9),
    "DE": ("Germany", 51.2, 10.4),
    "NL": ("Netherlands", 52.1, 5.3),
    "GB": ("United Kingdom", 55.4, -3.4),
    "UK": ("United Kingdom", 55.4, -3.4),
    "SG": ("Singapore", 1.35, 103.8),
    "FR": ("France", 46.2, 2.2),
    "CA": ("Canada", 56.1, -106.3),
    "AU": ("Australia", -25.3, 133.8),
    "JP": ("Japan", 36.2, 138.3),
    "HK": ("Hong Kong", 22.3, 114.2),
    "RU": ("Russia", 61.5, 105.3),
    "CN": ("China", 35.9, 104.2),
    "BR": ("Brazil", -14.2, -51.9),
    "IE": ("Ireland", 53.4, -8.2),
    "FI": ("Finland", 61.9, 25.7),
    "SE": ("Sweden", 60.1, 18.6),
    "CH": ("Switzerland", 46.8, 8.2),
    "PL": ("Poland", 51.9, 19.1),
    "IT": ("Italy", 41.9, 12.6),
    "ES": ("Spain", 40.5, -3.7),
    "KR": ("South Korea", 35.9, 127.8),
    "ID": ("Indonesia", -0.8, 113.9),
    "MY": ("Malaysia", 4.2, 101.9),
    "AE": ("United Arab Emirates", 23.4, 53.8),
    "ZA": ("South Africa", -30.6, 22.9),
    "TR": ("Turkey", 38.9, 35.2),
    "VN": ("Vietnam", 14.1, 108.3),
    "TH": ("Thailand", 15.9, 100.9),
    "PH": ("Philippines", 12.9, 121.8),
    "TW": ("Taiwan", 23.7, 120.9),
    "UA": ("Ukraine", 48.4, 31.2),
    "RO": ("Romania", 45.9, 24.9),
    "BG": ("Bulgaria", 42.7, 25.5),
    "CZ": ("Czechia", 49.8, 15.5),
    "AT": ("Austria", 47.5, 14.6),
    "BE": ("Belgium", 50.5, 4.5),
    "DK": ("Denmark", 56.3, 9.5),
    "NO": ("Norway", 60.5, 8.5),
    "PT": ("Portugal", 39.4, -8.2),
    "MX": ("Mexico", 23.6, -102.6),
    "AR": ("Argentina", -38.4, -63.6),
    "CL": ("Chile", -35.7, -71.5),
    "CO": ("Colombia", 4.6, -74.3),
    "NZ": ("New Zealand", -40.9, 174.9),
    "IL": ("Israel", 31.0, 34.9),
    "SA": ("Saudi Arabia", 23.9, 45.1),
    "EG": ("Egypt", 26.8, 30.8),
    "NG": ("Nigeria", 9.1, 8.7),
    "KE": ("Kenya", -0.02, 37.9),
    "PK": ("Pakistan", 30.4, 69.3),
    "BD": ("Bangladesh", 23.7, 90.4),
    "LK": ("Sri Lanka", 7.9, 80.8),
    "NP": ("Nepal", 28.4, 84.1),
    "LU": ("Luxembourg", 49.8, 6.1),
    "LT": ("Lithuania", 55.2, 23.9),
    "LV": ("Latvia", 56.9, 24.6),
    "EE": ("Estonia", 58.6, 25.0),
    "HU": ("Hungary", 47.2, 19.5),
    "GR": ("Greece", 39.1, 21.8),
    "HR": ("Croatia", 45.1, 15.2),
    "SK": ("Slovakia", 48.7, 19.7),
    "SI": ("Slovenia", 46.2, 14.9),
    "EU": ("Europe", 50.1, 14.4),
    "SC": ("Seychelles", -4.7, 55.5),
    "PA": ("Panama", 8.5, -80.8),
    "CY": ("Cyprus", 35.1, 33.4),
    "IS": ("Iceland", 64.9, -19.0),
    "MD": ("Moldova", 47.4, 28.4),
}


def _country_from_asn_text(asn_text: str) -> str:
    m = re.search(r"\(([A-Z]{2})\)\s*$", (asn_text or "").strip())
    return m.group(1) if m else ""


def _domain_age_from_created(created_on: str, today: Optional[dt.date] = None) -> Optional[int]:
    s = (created_on or "").strip()[:10]
    if not s:
        return None
    try:
        d = dt.date.fromisoformat(s)
        ref = today or dt.datetime.now(IST).date()
        age = (ref - d).days
        return age if age >= 0 else 0
    except ValueError:
        return None


_RDAP_CACHE_TTL_SECONDS = 7 * 86400
_RDAP_DELAY_SECONDS = 1.0
_RDAP_TIMEOUT_SECONDS = 10

CRTSH_PG_SQL = """
SELECT
    cai.NAME_VALUE,
    ca.NAME AS issuer_name,
    x509_notBefore(cai.CERTIFICATE) AS entry_timestamp
FROM certificate_and_identities cai
JOIN ca ON ca.ID = cai.ISSUER_CA_ID
WHERE plainto_tsquery('certwatch', %s) @@ identities(cai.CERTIFICATE)
  AND x509_notBefore(cai.CERTIFICATE) >= %s
  AND x509_notAfter(cai.CERTIFICATE) > now()
LIMIT 500
"""


def _extract_vcard_field(entity: dict, field_name: str) -> str:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return ""
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and str(item[0]).lower() == field_name:
            val = item[3]
            if isinstance(val, list):
                joined = " ".join(str(x).strip() for x in val if str(x).strip())
                if joined:
                    return joined
            elif str(val).strip():
                return str(val).strip()
    return ""


def parse_rdap_hosting(data: dict) -> dict:
    """Extract network/org name and country from an RDAP IP response."""
    if not isinstance(data, dict):
        return {"hosting": "", "org": "", "country": ""}
    country = str(data.get("country") or "").strip().upper()
    net_name = str(data.get("name") or "").strip()

    preferred_roles = ("registrant", "technical", "administrative")
    org_name = ""
    fallback_org = ""
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        name = _extract_vcard_field(entity, "fn") or _extract_vcard_field(entity, "org")
        if not name:
            continue
        if any(r in preferred_roles for r in roles):
            org_name = name
            break
        if "abuse" not in roles and not fallback_org:
            fallback_org = name
    org = org_name or fallback_org or net_name
    hosting = f"{org} ({country})" if (org and country) else (org or country)
    return {"hosting": hosting, "org": org, "country": country}


def _default_fetch_rdap(ip: str, timeout: int = _RDAP_TIMEOUT_SECONDS) -> dict:
    url = f"https://rdap.org/ip/{urllib.parse.quote(ip, safe=':.')}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": _USER_AGENT,
            "Accept": "application/rdap+json, application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    if not raw:
        return {}
    data = json.loads(raw)
    return data if isinstance(data, dict) else {}


def lookup_hosting(
    conn,
    ip: str,
    geo_fn: Optional[Callable[[str], dict]] = None,
    rdap_fn: Optional[Callable[[str, int], dict]] = None,
    rate_state: Optional[dict] = None,
    deadline: Optional[float] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    errors: Optional[list[str]] = None,
    now_epoch_fn: Callable[[], float] = time.time,
) -> dict:
    """Resolve IP hosting/ASN: DB-IP first, then 7-day DB cache, then public RDAP (max 1 req/s)."""
    clean_ip = (ip or "").strip()
    if not clean_ip:
        return {}
    try:
        addr = ipaddress.ip_address(clean_ip)
    except ValueError:
        return {}
    if not addr.is_global:
        return {}

    # 1. Local DB-IP Lite first when available
    try:
        g = (geo_fn or geo.lookup)(clean_ip) or {}
        formatted = _format_asn(g)
        if formatted:
            return {
                "asn": formatted,
                "as_org": g.get("as_org", ""),
                "country": g.get("country", ""),
                "source": "dbip",
            }
    except Exception:
        pass

    # 2. 7-day database cache
    now_epoch = now_epoch_fn()
    try:
        row = conn.execute(
            "SELECT hosting, org, country, fetched_at FROM ip_rdap_cache WHERE ip = ?",
            (clean_ip,),
        ).fetchone()
        if row and (now_epoch - float(row["fetched_at"])) < _RDAP_CACHE_TTL_SECONDS:
            hosting = str(row["hosting"] or "")
            org = str(row["org"] or "")
            country = str(row["country"] or "")
            return {
                "asn": hosting,
                "as_org": org or hosting,
                "country": country,
                "source": "rdap_cache",
            }
    except Exception:
        pass

    # 3. Public RDAP fallback (max 1 request per second, timeout 10 s)
    if deadline is not None and time.monotonic() >= deadline:
        return {"source": "rdap_skipped"}
    if rate_state is not None:
        last_ts = rate_state.get("last_rdap_ts")
        if last_ts is not None:
            wait = _RDAP_DELAY_SECONDS - (time.monotonic() - last_ts)
            if wait > 0:
                if deadline is not None and (time.monotonic() + wait) >= deadline:
                    return {"source": "rdap_skipped"}
                sleep_fn(wait)
        rate_state["last_rdap_ts"] = time.monotonic()

    try:
        fetcher = rdap_fn or _default_fetch_rdap
        raw = fetcher(clean_ip, _RDAP_TIMEOUT_SECONDS)
        parsed = parse_rdap_hosting(raw)
        hosting = parsed["hosting"]
        org = parsed["org"]
        country = parsed["country"]
        conn.execute(
            "INSERT OR REPLACE INTO ip_rdap_cache (ip, hosting, org, country, fetched_at) VALUES (?, ?, ?, ?, ?)",
            (clean_ip, hosting, org, country, now_epoch),
        )
        return {
            "asn": hosting,
            "as_org": org or hosting,
            "country": country,
            "source": "rdap",
        }
    except Exception as exc:
        if errors is not None:
            errors.append(f"RDAP ({clean_ip}): {type(exc).__name__}")
        return {"source": "rdap_failed"}


def _safe_err_text(exc: Exception, max_len: int = 180) -> str:
    """Flatten exception text and redact any credential/password/API key fragments."""
    msg = re.sub(r"\s+", " ", str(exc or "")).strip()
    msg = re.sub(r"(?i)(password\s*[=:]\s*)[^\s;,]+", r"\1***", msg)
    msg = re.sub(r"(?i)([?&]key=)[^&\s]+", r"\1***", msg)
    msg = re.sub(r"(?i)((?:api[-_]?key|auth[-_]?key|x-apikey|token)\s*[=:]\s*)[^\s;,&]+", r"\1***", msg)
    msg = re.sub(r"(://[^:/\s]+:)[^@/\s]+(@)", r"\1***\2", msg)
    return msg[:max_len]


def _default_connect_crtsh_pg(timeout: int = 10):
    import psycopg
    return psycopg.connect(
        host="crt.sh",
        port=5432,
        dbname="certwatch",
        user="guest",
        sslmode="disable",
        connect_timeout=timeout,
        autocommit=True,
        options="-c statement_timeout=30000",
    )


def backfill_lead_hosting(
    conn,
    limit: int = 150,
    geo_fn: Optional[Callable[[str], dict]] = None,
    rdap_fn: Optional[Callable[[str, int], dict]] = None,
    deadline: Optional[float] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[dict, list[str]]:
    """Fill missing ASN/hosting on up to `limit` existing leads via DB-IP -> cache -> RDAP (1 req/s)."""
    rows = conn.execute(
        """
        SELECT domain, ip
        FROM patrol_leads
        WHERE ip != '' AND (asn = '' OR asn IS NULL)
        ORDER BY score DESC, last_seen DESC, domain ASC
        LIMIT ?
        """,
        (max(0, int(limit)),),
    ).fetchall()
    errors: list[str] = []
    rate_state: dict = {}
    checked = updated = cache_hits = failed = rdap_calls = 0
    for row in rows:
        if deadline is not None and time.monotonic() >= deadline:
            break
        dom = row["domain"]
        ip = (row["ip"] or "").strip()
        if not ip:
            continue
        checked += 1
        info = lookup_hosting(
            conn,
            ip,
            geo_fn=geo_fn,
            rdap_fn=rdap_fn,
            rate_state=rate_state,
            deadline=deadline,
            sleep_fn=sleep_fn,
            errors=errors,
        )
        src = info.get("source")
        if src == "rdap":
            rdap_calls += 1
        elif src == "rdap_cache":
            cache_hits += 1
        elif src == "rdap_failed":
            failed += 1
        hosting = (info.get("asn") or "").strip()
        if hosting:
            conn.execute("UPDATE patrol_leads SET asn = ? WHERE domain = ?", (hosting, dom))
            updated += 1
    conn.commit()
    return {
        "checked": checked,
        "updated": updated,
        "rdap_calls": rdap_calls,
        "cache_hits": cache_hits,
        "failed": failed,
    }, errors


def query_crtsh_pg(pg_conn, keyword: str, cutoff_utc: dt.datetime) -> list[dict]:
    """Query crt.sh's official read-only public PostgreSQL database (LIMIT 500, 30 s timeout)."""
    with pg_conn.cursor() as cur:
        cur.execute(CRTSH_PG_SQL, (keyword, cutoff_utc))
        rows = cur.fetchall()
    out: list[dict] = []
    for row in rows:
        if isinstance(row, dict):
            name_val = row.get("name_value") or row.get("NAME_VALUE") or ""
            issuer = row.get("issuer_name") or ""
            ts = row.get("entry_timestamp")
        else:
            name_val = row[0] if len(row) > 0 and row[0] is not None else ""
            issuer = row[1] if len(row) > 1 and row[1] is not None else ""
            ts = row[2] if len(row) > 2 else None
        if isinstance(ts, dt.datetime):
            ts_str = ts.astimezone(dt.timezone.utc).isoformat() if ts.tzinfo else ts.replace(tzinfo=dt.timezone.utc).isoformat()
        else:
            ts_str = str(ts or "")
        out.append({
            "name_value": str(name_val),
            "issuer_name": str(issuer),
            "entry_timestamp": ts_str,
        })
    return out


# -------------------------------------------------------- passive CT monitoring
def _default_fetch_crtsh(url: str, timeout: int = 20) -> list[dict]:
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    if not raw:
        return []
    data = json.loads(raw)
    return data if isinstance(data, list) else []


def query_crtsh(
    keyword: str,
    timeout: int = 15,
    max_retries: int = 1,
    retry_delay: float = 20.0,
    deadline: Optional[float] = None,
    fetch_fn: Optional[Callable[[str, int], list[dict]]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> list[dict]:
    """Query crt.sh using an index-friendly prefix pattern with one retry after retry_delay on 502/404."""
    url = "https://crt.sh/?" + urllib.parse.urlencode(
        {"q": f"{keyword}%", "output": "json", "exclude": "expired"}
    )
    fetcher = fetch_fn or _default_fetch_crtsh
    last_err: Optional[Exception] = None
    for attempt in range(max_retries + 1):
        try:
            rows = fetcher(url, timeout)
            return rows if isinstance(rows, list) else []
        except urllib.error.HTTPError as exc:
            last_err = exc
            can_wait = deadline is None or (time.monotonic() + retry_delay) < deadline
            if exc.code in (404, 429, 500, 502, 503, 504) and attempt < max_retries and can_wait:
                sleep_fn(retry_delay)
                continue
            raise
        except (urllib.error.URLError, TimeoutError, socket.timeout, json.JSONDecodeError, OSError) as exc:
            last_err = exc
            can_wait = deadline is None or (time.monotonic() + retry_delay) < deadline
            if attempt < max_retries and can_wait:
                sleep_fn(retry_delay)
                continue
            raise
    if last_err:
        raise last_err
    return []


def _parse_ct_timestamp(raw: str) -> Optional[dt.datetime]:
    if not raw:
        return None
    s = str(raw).strip().rstrip("Z").split(".")[0]
    try:
        return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def _match_brand_for_domain(domain: str, brands: list[str], threshold: float) -> Optional[str]:
    lab = label_of(domain)
    sk = skeleton(lab)
    toks = [skeleton(t) for t in _tokens(lab)]
    for b in brands:
        b_low = b.lower()
        if any(t == b_low for t in toks):
            return b_low
        if len(b_low) >= 4 and b_low in sk:
            return b_low
        if len(b_low) >= 4 and any(SequenceMatcher(None, t, b_low).ratio() >= threshold for t in toks):
            return b_low
    return None


def ct_watch(
    conn,
    cfg: dict,
    quick_hours: Optional[int] = None,
    deadline: Optional[float] = None,
    fetch_fn: Optional[Callable[[str, int], list[dict]]] = None,
    pg_connect_fn: Optional[Callable[[], object]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[dict[str, dict], dict, list[str]]:
    """Query crt.sh via its official public read-only Postgres interface (one connection per run),
    falling back to the JSON API if Postgres is unavailable or fails.
    Keywords skipped/failed in the previous run are placed FIRST this run."""
    p = cfg.get("patrol", {})
    base_keywords = list(dict.fromkeys(k.lower() for k in p.get("ct_keywords", [])))
    retry_raw = get_meta(conn, "patrol_ct_retry_first")
    try:
        retry_first = [k.lower() for k in json.loads(retry_raw) if isinstance(k, str)] if retry_raw else []
    except Exception:
        retry_first = []
    # Prioritise previously failed/skipped keywords that are still configured
    keywords = [k for k in retry_first if k in base_keywords]
    keywords.extend(k for k in base_keywords if k not in keywords)

    brands = _brands(cfg)
    official = _official(cfg)
    threshold = float(cfg.get("lookalike_similarity", 0.82))
    delay = max(0.0, float(p.get("ct_delay_seconds", _DEFAULT_CT_DELAY)))
    retry_delay = max(0.0, float(p.get("ct_retry_delay_seconds", 20.0)))
    now_utc = dt.datetime.now(dt.timezone.utc)

    leads: dict[str, dict] = {}
    errors: list[str] = []
    skipped_keywords: list[str] = []
    queried = 0
    failed = 0
    certs_seen = 0
    last_req_ts: Optional[float] = None

    # Test isolation: if caller explicitly injects JSON fetch_fn without pg_connect_fn, skip real PG.
    use_pg = not (fetch_fn is not None and pg_connect_fn is None)
    pg_conn = None
    backend = "json"
    if use_pg:
        try:
            pg_conn = (pg_connect_fn or _default_connect_crtsh_pg)()
            backend = "postgres"
        except Exception as exc:
            backend = "json_fallback"
            detail = _safe_err_text(exc)
            msg = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
            errors.append(f"CT Postgres unavailable ({msg}); falling back to JSON API")

    try:
        for idx, kw in enumerate(keywords):
            if deadline is not None and time.monotonic() >= deadline:
                remaining = keywords[idx:]
                skipped_keywords.extend(k for k in remaining if k not in skipped_keywords)
                errors.append(f"CT watch stopped at deadline after {queried} keyword(s)")
                break

            cursor_key = f"patrol_ct_cursor:{kw}"
            stored_cursor = get_meta(conn, cursor_key)
            if quick_hours is not None:
                cutoff = now_utc - dt.timedelta(hours=quick_hours)
            elif stored_cursor:
                parsed = _parse_ct_timestamp(stored_cursor)
                cutoff = parsed if parsed else now_utc - dt.timedelta(hours=_STALE_CURSOR_HOURS)
            else:
                cutoff = now_utc - dt.timedelta(hours=_STALE_CURSOR_HOURS)

            if last_req_ts is not None and delay > 0:
                elapsed = time.monotonic() - last_req_ts
                wait = delay - elapsed
                if wait > 0:
                    if deadline is not None and time.monotonic() + wait >= deadline:
                        remaining = keywords[idx:]
                        skipped_keywords.extend(k for k in remaining if k not in skipped_keywords)
                        errors.append(f"CT watch stopped before deadline (skipped '{kw}')")
                        break
                    sleep_fn(wait)

            last_req_ts = time.monotonic()
            queried += 1
            rows: Optional[list[dict]] = None
            if pg_conn is not None:
                try:
                    rows = query_crtsh_pg(pg_conn, kw, cutoff)
                except Exception as exc:
                    detail = _safe_err_text(exc)
                    msg = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
                    errors.append(f"CT PG ({kw}) ({msg}); trying JSON fallback")
                    backend = "json_fallback"

            if rows is None:
                try:
                    http_timeout = 15
                    if deadline is not None:
                        rem = deadline - time.monotonic()
                        if rem <= 1.0:
                            remaining = keywords[idx:]
                            skipped_keywords.extend(k for k in remaining if k not in skipped_keywords)
                            errors.append(f"CT watch stopped at deadline before JSON query for '{kw}'")
                            break
                        http_timeout = max(1, min(15, int(rem)))
                    rows = query_crtsh(
                        kw,
                        timeout=http_timeout,
                        max_retries=1,
                        retry_delay=retry_delay,
                        deadline=deadline,
                        fetch_fn=fetch_fn,
                        sleep_fn=sleep_fn,
                    )
                except Exception as exc:
                    failed += 1
                    if kw not in skipped_keywords:
                        skipped_keywords.append(kw)
                    reason = f"{type(exc).__name__}: {_safe_err_text(exc, 100)}"
                    errors.append(f"CT ({kw}): skipped this run ({reason}) – retrying first next run")
                    continue

            max_ts: Optional[dt.datetime] = None
            for row in rows[:500]:
                if not isinstance(row, dict):
                    continue
                ts = _parse_ct_timestamp(str(row.get("entry_timestamp") or ""))
                if ts is None:
                    continue
                if ts < cutoff:
                    continue
                certs_seen += 1
                if max_ts is None or ts > max_ts:
                    max_ts = ts
                issuer = str(row.get("issuer_name") or "").strip()
                names_raw = str(row.get("name_value") or "").split("\n")
                if row.get("common_name"):
                    names_raw.append(str(row["common_name"]))
                for raw_name in names_raw:
                    dom = clean_domain(raw_name)
                    if not is_valid_hostname(dom) or is_reserved_domain(dom):
                        continue
                    if is_official_domain(dom, official):
                        continue
                    matched_brand = _match_brand_for_domain(dom, brands, threshold)
                    if not matched_brand and kw not in label_of(dom):
                        continue
                    brand_label = matched_brand or kw
                    entry = leads.setdefault(
                        dom,
                        {
                            "domain": dom,
                            "brand": brand_label,
                            "signals": [],
                            "reasons": [],
                            "ip": "",
                            "asn": "",
                            "as_org": "",
                            "registrar": "",
                            "created_on": "",
                            "domain_age_days": None,
                            "privacy_protected": None,
                            "nameservers": "",
                            "mx": "",
                            "cert_issuer": issuer,
                        },
                    )
                    if "new_certificate" not in entry["signals"]:
                        entry["signals"].append("new_certificate")
                    reason = f"New certificate naming '{brand_label}'"
                    if issuer:
                        reason += f" (issuer: {issuer[:80]})"
                    if reason not in entry["reasons"]:
                        entry["reasons"].append(reason)

            if max_ts is not None:
                prev_dt = _parse_ct_timestamp(stored_cursor) if stored_cursor else None
                if prev_dt is None or max_ts > prev_dt:
                    set_meta(conn, cursor_key, max_ts.isoformat())
    finally:
        if pg_conn is not None:
            try:
                pg_conn.close()
            except Exception:
                pass

    if quick_hours is None:
        set_meta(conn, "patrol_ct_retry_first", json.dumps(skipped_keywords))
    status = "ok" if failed == 0 and queried > 0 else ("partial" if failed < queried else ("failed" if queried > 0 else "skipped"))
    stats = {
        "status": status,
        "backend": backend,
        "keywords_total": len(keywords),
        "keywords_queried": queried,
        "keywords_failed": failed,
        "skipped_keywords": skipped_keywords,
        "certificates_scanned": certs_seen,
        "leads_found": len(leads),
    }
    return leads, stats, errors


# ------------------------------------------------------ passive DNS & WHOIS
def resolve_domain_passive(domain: str, timeout: float = 2.0) -> dict:
    """Resolve A/AAAA, NS, and MX records passively with strict timeouts."""
    out = {
        "dns_status": "DNS resolution failure",
        "ip": "",
        "ips": [],
        "nameservers": "",
        "mx": "",
        "cname": "",
    }
    ips: list[str] = []
    try:
        import dns.resolver  # optional dependency

        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        try:
            cname_ans = resolver.resolve(domain, "CNAME")
            out["cname"] = ", ".join(sorted({str(r.target).lower().rstrip(".") for r in cname_ans}))
        except Exception:
            pass
        for rtype in ("A", "AAAA"):
            try:
                ans = resolver.resolve(domain, rtype)
                for r in ans:
                    ip = str(r).strip()
                    if ip and ip not in ips:
                        ips.append(ip)
                if rtype == "A" and ips:
                    break
            except Exception as exc:
                # NXDOMAIN means domain does not exist; no need to query AAAA
                if rtype == "A" and type(exc).__name__ == "NXDOMAIN":
                    return out
                continue
        if ips:
            out["ip"] = ips[0]
            out["ips"] = ips
            out["dns_status"] = "OK"
            try:
                ns_ans = resolver.resolve(domain, "NS")
                out["nameservers"] = ", ".join(sorted({str(r).lower().rstrip(".") for r in ns_ans}))
            except Exception:
                pass
            try:
                mx_ans = resolver.resolve(domain, "MX")
                out["mx"] = ", ".join(sorted({str(r.exchange).lower().rstrip(".") for r in mx_ans}))
            except Exception:
                pass
        return out
    except ImportError:
        pass
    except Exception:
        return out

    # Fallback: stdlib socket resolution (A/AAAA)
    try:
        old_to = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            infos = socket.getaddrinfo(domain, None)
        finally:
            socket.setdefaulttimeout(old_to)
        for info in infos:
            ip = info[4][0]
            if ip and ip not in ips:
                ips.append(ip)
        if ips:
            out["ip"] = ips[0]
            out["ips"] = ips
            out["dns_status"] = "OK"
    except Exception:
        pass
    return out


def _typo_labels(brand: str) -> list[str]:
    """Typo and homoglyph labels for a brand in deterministic order."""
    labels: list[str] = [brand]
    for i in range(len(brand)):
        labels.append(brand[:i] + brand[i + 1:])
        labels.append(brand[:i] + brand[i] + brand[i:])
        if i < len(brand) - 1:
            labels.append(brand[:i] + brand[i + 1] + brand[i] + brand[i + 2:])
        if brand[i] in HOMO:
            labels.append(brand[:i] + HOMO[brand[i]] + brand[i + 1:])
    return list(dict.fromkeys(l for l in labels if len(l) >= 3))


def build_live_candidates(cfg: dict) -> list[tuple[str, str]]:
    """Generate deterministic likelihood-ordered (domain, brand) list excluding official & reserved names.

    Tier 1: brand + priority scam keywords on priority TLDs (interleaved across brands).
    Tier 2: typo / homoglyph variants of each brand on priority TLDs, then other live TLDs.
    Tier 3: all remaining generated candidates in sorted order.
    """
    p = cfg.get("patrol", {})
    brands = _brands(cfg)
    official = _official(cfg)
    all_keywords = [k.lower() for k in p.get("look_alike_keywords", [])]
    priority_keywords = [k.lower() for k in p.get("priority_keywords", [
        "kyc", "update", "refund", "reward", "verify", "online", "pay", "bill",
        "care", "help", "loan", "bonus", "offer", "login", "secure",
    ])]
    live_tlds = [
        t.lower() for t in p.get("look_alike_tlds", ["com", "in"])
        if t.lower() not in ("test", "example", "invalid", "localhost")
    ]
    priority_tlds = [
        t.lower() for t in p.get("priority_tlds", [
            "com", "in", "co.in", "online", "site", "xyz", "top", "info",
        ])
        if t.lower() not in ("test", "example", "invalid", "localhost")
    ]
    ordered_tlds = list(dict.fromkeys(priority_tlds + live_tlds))
    other_tlds = [t for t in ordered_tlds if t not in priority_tlds]

    seen: set[str] = set()
    out: list[tuple[str, str]] = []

    def _add(dom: str, brand: str) -> None:
        d = clean_domain(dom)
        if d in seen:
            return
        if not is_valid_hostname(d) or is_reserved_domain(d):
            return
        if is_official_domain(d, official):
            return
        seen.add(d)
        out.append((d, brand))

    # Tier 1: brand + priority keywords on priority TLDs (interleaved across brands)
    for k in priority_keywords:
        for t in priority_tlds:
            for b in brands:
                for label in (f"{b}-{k}", f"{k}-{b}", f"{b}{k}", f"{b}-{k}-online", f"online{b}-{k}"):
                    if len(label) >= 3:
                        _add(f"{label}.{t}", b)

    # Tier 2: typo / homoglyph variants (priority TLDs first, then remaining live TLDs)
    typo_by_brand = {b: _typo_labels(b) for b in brands}
    for t in priority_tlds + other_tlds:
        for b in brands:
            for label in typo_by_brand[b]:
                _add(f"{label}.{t}", b)

    # Tier 3: remaining generated combinations in deterministic sorted order
    rest: dict[str, str] = {}
    all_kw_combined = list(dict.fromkeys(all_keywords + priority_keywords))
    for b in brands:
        for dom in look_alike_candidates(b, all_kw_combined, ordered_tlds):
            d = clean_domain(dom)
            if d in seen or not is_valid_hostname(d) or is_reserved_domain(d):
                continue
            if is_official_domain(d, official):
                continue
            rest.setdefault(d, b)
    for d in sorted(rest):
        _add(d, rest[d])
    return out


def _format_asn(geo_res: dict) -> str:
    asn = geo_res.get("asn")
    org = geo_res.get("as_org") or ""
    if asn and org:
        return f"AS{asn} {org}"
    if asn:
        return f"AS{asn}"
    return org


def lookalike_sweep(
    conn,
    cfg: dict,
    existing_leads: dict[str, dict],
    deadline: Optional[float] = None,
    resolve_fn: Optional[Callable[[str], dict]] = None,
    whois_fn: Optional[Callable[[str], dict]] = None,
    geo_fn: Optional[Callable[[str], dict]] = None,
    rdap_fn: Optional[Callable[[str, int], dict]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[dict[str, dict], dict, list[str]]:
    """Sweep one rotating slice of generated look-alike domains via passive DNS."""
    p = cfg.get("patrol", {})
    slice_size = max(1, int(p.get("slice_size", _DEFAULT_SLICE_SIZE)))
    max_workers = max(1, min(20, int(p.get("dns_max_workers", _DEFAULT_DNS_WORKERS))))
    whois_delay = max(0.0, float(p.get("whois_delay_seconds", _DEFAULT_WHOIS_DELAY)))

    candidates = build_live_candidates(cfg)
    total = len(candidates)
    if total == 0:
        return existing_leads, {"status": "skipped", "total_candidates": 0, "slice_checked": 0, "resolved": 0}, []

    raw_offset = get_meta(conn, "patrol_slice_offset")
    try:
        offset = int(raw_offset) % total if raw_offset else 0
    except ValueError:
        offset = 0

    end = offset + slice_size
    if end <= total:
        batch = candidates[offset:end]
        next_offset = end % total
    else:
        batch = candidates[offset:] + candidates[: end - total]
        next_offset = end % total

    resolver = resolve_fn or resolve_domain_passive
    whois_lookup = whois_fn or whois_info
    geo_lookup = geo_fn or geo.lookup
    errors: list[str] = []
    resolved_pairs: list[tuple[str, str, dict]] = []

    dns_deadline = (deadline - 45.0) if (deadline is not None and (deadline - time.monotonic()) > 90.0) else deadline

    def _safe_resolve(item: tuple[str, str]) -> tuple[str, str, dict]:
        dom, brand = item
        if dns_deadline is not None and time.monotonic() >= dns_deadline:
            return dom, brand, {"dns_status": "Skipped (deadline)", "ip": ""}
        try:
            return dom, brand, resolver(dom)
        except Exception as exc:
            return dom, brand, {"dns_status": f"Error ({type(exc).__name__})", "ip": ""}

    dns_checked = 0
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        for dom, brand, dns_res in ex.map(_safe_resolve, batch):
            if dns_res.get("dns_status") != "Skipped (deadline)":
                dns_checked += 1
            if dns_res.get("dns_status") == "OK" and dns_res.get("ip"):
                resolved_pairs.append((dom, brand, dns_res))

    next_offset = (offset + (dns_checked if dns_checked > 0 else len(batch))) % total
    set_meta(conn, "patrol_slice_offset", str(next_offset))

    whois_done = 0
    whois_failed = 0
    rdap_checked = 0
    rdap_cache_hits = 0
    rdap_failed = 0
    rdap_rate_state: dict = {}
    last_whois_ts: Optional[float] = None
    for dom, brand, dns_res in resolved_pairs:
        entry = existing_leads.setdefault(
            dom,
            {
                "domain": dom,
                "brand": brand,
                "signals": [],
                "reasons": [],
                "ip": "",
                "asn": "",
                "as_org": "",
                "registrar": "",
                "created_on": "",
                "domain_age_days": None,
                "privacy_protected": None,
                "nameservers": "",
                "mx": "",
            },
        )
        if "look_alike" not in entry["signals"]:
            entry["signals"].append("look_alike")
        reason = f"Possible look-alike of {brand.upper()} (resolves in DNS)"
        if reason not in entry["reasons"]:
            entry["reasons"].append(reason)

        entry["ip"] = dns_res.get("ip") or entry.get("ip", "")
        if dns_res.get("ips"):
            entry["ips"] = list(dns_res["ips"])
        entry["nameservers"] = dns_res.get("nameservers") or entry.get("nameservers", "")
        entry["mx"] = dns_res.get("mx") or entry.get("mx", "")
        entry["cname"] = dns_res.get("cname") or entry.get("cname", "")

        if entry["ip"]:
            host_info = lookup_hosting(
                conn,
                entry["ip"],
                geo_fn=geo_lookup,
                rdap_fn=rdap_fn,
                rate_state=rdap_rate_state,
                deadline=deadline,
                sleep_fn=sleep_fn,
                errors=errors,
            )
            if host_info.get("as_org"):
                entry["as_org"] = host_info["as_org"]
            if host_info.get("asn"):
                entry["asn"] = host_info["asn"]
            src = host_info.get("source")
            if src == "rdap":
                rdap_checked += 1
            elif src == "rdap_cache":
                rdap_cache_hits += 1
            elif src == "rdap_failed":
                rdap_failed += 1

        if deadline is None or time.monotonic() < deadline:
            if last_whois_ts is not None and whois_delay > 0:
                wait = whois_delay - (time.monotonic() - last_whois_ts)
                if wait > 0:
                    sleep_fn(wait)
            last_whois_ts = time.monotonic()
            whois_done += 1
            try:
                w = whois_lookup(dom) or {}
                if w.get("whois_status") == "OK":
                    entry["registrar"] = str(w.get("registrar") or entry.get("registrar", ""))
                    entry["created_on"] = str(w.get("created") or entry.get("created_on", ""))[:10]
                    entry["domain_age_days"] = w.get("domain_age_days")
                    entry["privacy_protected"] = w.get("privacy_protected")
                    if not entry["nameservers"] and w.get("nameservers"):
                        entry["nameservers"] = str(w["nameservers"])
                elif w.get("whois_status"):
                    whois_failed += 1
            except Exception as exc:
                whois_failed += 1
                errors.append(f"WHOIS ({dom}): {type(exc).__name__}")

    stats = {
        "status": "ok",
        "total_candidates": total,
        "slice_offset": offset,
        "next_offset": next_offset,
        "slice_checked": dns_checked,
        "resolved": len(resolved_pairs),
        "whois_checked": whois_done,
        "whois_failed": whois_failed,
        "rdap_checked": rdap_checked,
        "rdap_cache_hits": rdap_cache_hits,
        "rdap_failed": rdap_failed,
    }
    return existing_leads, stats, errors


# ------------------------------------------------------- scoring & correlation
_DEFAULT_PATROL_SCORING: dict = {
    "look_alike": 15,
    "new_certificate": 12,
    "privacy_whois": 5,
    "shared_ip_flagged": 20,
    "shared_ns_flagged": 18,
    "lookalike_of_flagged": 20,
    "age_very_new_days": 7,
    "age_very_new_points": 25,
    "age_new_days": 30,
    "age_new_points": 15,
    "age_old_days": 1825,
    "age_old_points": -15,
    "parked_points": -25,
    "parked_ns_keywords": [
        "sedoparking", "parkingcrew", "bodis", "dan.com", "afternic", "above.com",
        "hugedomains", "cashparking", "domainmarket", "sav.com", "undeveloped",
        "parklogic", "voodoo.com", "fastpark", "parktons", "buydomains",
        "namebrightdns", "rookdns", "giantpanda",
    ],
    "parked_ips": [
        "64.190.63.", "91.195.240.", "104.247.81.", "199.59.243.",
        "34.102.136.180", "15.197.142.173", "3.33.152.147", "3.33.130.190",
        "15.197.148.33", "103.224.182.", "103.224.212.",
    ],
    "mail_ready_max_age_days": 30,
    "mail_ready_points": 10,
    "risky_tld_points": 8,
    "risky_tlds": [
        "xyz", "top", "site", "online", "info", "club", "vip", "click",
        "link", "live", "buzz", "work", "icu", "cfd", "sbs", "tk", "ml", "ga", "cf", "gq",
    ],
    "brand_scam_keyword_points": 12,
    "scam_name_keywords": [
        "login", "kyc", "refund", "verify", "support", "update", "reward", "rewards",
        "bill", "pay", "care", "help", "helpdesk", "loan", "secure", "alert",
        "claim", "unblock", "bonus", "offer", "otp", "bank", "portal",
    ],
    "gsb_malicious_points": 45,
    "urlhaus_malicious_points": 45,
    "vt_high_threshold": 3,
    "vt_high_points": 30,
    "vt_low_threshold": 1,
    "vt_low_points": 12,
    "reputation_top_n": 50,
    "vt_max_per_run": 8,
    "vt_max_per_day": 450,
    "vt_min_interval_seconds": 15.5,
}

_MULTI_PART_TLDS = ("co.in", "org.in", "gov.in", "net.in", "ac.in", "edu.in", "co.uk", "org.uk", "com.au")
_REP_CACHE_TTL_SECONDS = 24 * 3600


def _patrol_scfg(cfg: dict) -> dict:
    merged = dict(_DEFAULT_PATROL_SCORING)
    merged.update(cfg.get("patrol", {}).get("scoring") or {})
    return merged


def _extract_host_from_url_or_domain(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if "://" in s:
        parsed = urllib.parse.urlparse(s)
        return clean_domain(parsed.hostname or "")
    return clean_domain(s.split("/")[0].split(":")[0])


def _extract_tld(domain: str) -> str:
    d = clean_domain(domain)
    if not d:
        return ""
    for mp in _MULTI_PART_TLDS:
        if d.endswith("." + mp):
            return mp
    parts = d.rsplit(".", 1)
    return parts[1].lower() if len(parts) == 2 else ""


def detect_brand_owned(lead: dict, official_domains: set[str] | list[str]) -> Optional[str]:
    """Return a reason if CNAME, NS, or passive redirect target belongs to an official brand domain."""
    if not official_domains:
        return None
    for target in _norm_ns(lead.get("cname")):
        if is_official_domain(target, official_domains):
            return f"Brand-owned: CNAME points to official domain {target}"
    for ns in _norm_ns(lead.get("nameservers")):
        if is_official_domain(ns, official_domains):
            return f"Brand-owned: nameserver {ns} belongs to official domain"
    for field in ("redirect_target", "final_url"):
        raw = str(lead.get(field) or "").strip()
        if raw:
            host = _extract_host_from_url_or_domain(raw)
            if host and is_official_domain(host, official_domains):
                return f"Brand-owned: redirect target {host} belongs to official domain"
    return None


def detect_parked(lead: dict, scfg: dict) -> Optional[str]:
    """Return a reason if nameservers, CNAME, or A record match a known domain parking service."""
    ns_keywords = [str(k).strip().lower() for k in scfg.get("parked_ns_keywords", []) if str(k).strip()]
    parked_ips = [str(p).strip() for p in scfg.get("parked_ips", []) if str(p).strip()]

    for ns in _norm_ns(lead.get("nameservers")):
        for kw in ns_keywords:
            if kw in ns:
                return f"Parked / for-sale domain (nameserver: {ns})"
    for cn in _norm_ns(lead.get("cname")):
        for kw in ns_keywords:
            if kw in cn:
                return f"Parked / for-sale domain (CNAME: {cn})"

    ips: list[str] = []
    raw_ips = lead.get("ips")
    if isinstance(raw_ips, (list, tuple, set)):
        ips.extend(str(x).strip() for x in raw_ips if str(x).strip())
    single_ip = str(lead.get("ip") or "").strip()
    if single_ip and single_ip not in ips:
        ips.append(single_ip)

    for ip in ips:
        for pat in parked_ips:
            if (pat.endswith(".") and ip.startswith(pat)) or (not pat.endswith(".") and ip == pat):
                return f"Parked / for-sale domain (parking IP: {ip})"
    return None


def _detect_brand_scam_keywords(domain: str, brand: str, scfg: dict, brands: list[str]) -> list[str]:
    """Return scam keywords appearing in the domain label outside the matched brand token itself."""
    lab = label_of(domain).lower()
    if not lab:
        return []
    matched_brand = ""
    b_norm = (brand or "").strip().lower()
    if b_norm and (b_norm in lab or b_norm in skeleton(lab)):
        matched_brand = b_norm
    else:
        for b in sorted(brands, key=len, reverse=True):
            bl = b.lower()
            if bl and (bl in lab or (len(bl) >= 4 and bl in skeleton(lab))):
                matched_brand = bl
                break
    if not matched_brand:
        return []
    # Strip the brand token itself so e.g. 'paytm' does not false-match 'pay'
    remainder = lab.replace(matched_brand, "-")
    rem_tokens = {t for t in _tokens(remainder) if t}
    keywords = [str(k).strip().lower() for k in scfg.get("scam_name_keywords", []) if str(k).strip()]
    hits: list[str] = []
    for kw in keywords:
        if kw in rem_tokens or (len(kw) >= 4 and kw in remainder):
            hits.append(kw)
    return sorted(set(hits))


# ------------------------------------------------------- reputation API lookups
def _get_rep_cache(conn, domain: str, source: str, now_epoch: float) -> Optional[dict]:
    try:
        row = conn.execute(
            "SELECT result_json, fetched_at FROM domain_reputation_cache WHERE domain = ? AND source = ?",
            (clean_domain(domain), source),
        ).fetchone()
        if row and (now_epoch - float(row["fetched_at"])) < _REP_CACHE_TTL_SECONDS:
            data = json.loads(row["result_json"] or "{}")
            return data if isinstance(data, dict) else None
    except Exception:
        pass
    return None


def _set_rep_cache(conn, domain: str, source: str, result: dict, now_epoch: float) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO domain_reputation_cache (domain, source, result_json, fetched_at) VALUES (?, ?, ?, ?)",
        (clean_domain(domain), source, json.dumps(result), now_epoch),
    )


def _default_fetch_gsb(domains: list[str], api_key: str, timeout: int = 10) -> dict:
    """Read-only Google Safe Browsing Lookup API v4 check (never submits URLs for scanning)."""
    url = "https://safebrowsing.googleapis.com/v4/threatMatches:find?" + urllib.parse.urlencode({"key": api_key})
    threat_entries = []
    for d in domains:
        threat_entries.append({"url": f"http://{d}/"})
        threat_entries.append({"url": f"https://{d}/"})
    body = json.dumps({
        "client": {"clientId": "netrawatch-patrol", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE", "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": threat_entries,
        },
    }).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": _USER_AGENT},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    data = json.loads(raw) if raw else {}
    return data if isinstance(data, dict) else {}


def _default_fetch_urlhaus(domain: str, auth_key: str, timeout: int = 10) -> dict:
    """Read-only abuse.ch URLhaus host lookup (never submits URLs)."""
    url = "https://urlhaus-api.abuse.ch/v1/host/"
    body = urllib.parse.urlencode({"host": domain}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Auth-Key": auth_key,
            "User-Agent": _USER_AGENT,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    data = json.loads(raw) if raw else {}
    return data if isinstance(data, dict) else {}


def _default_fetch_vt(domain: str, api_key: str, timeout: int = 10) -> dict:
    """Read-only VirusTotal domain report v3 lookup (never submits URLs)."""
    url = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(domain, safe='')}"
    req = urllib.request.Request(
        url,
        headers={"x-apikey": api_key, "User-Agent": _USER_AGENT},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"found": False, "data": {}}
        raise
    data = json.loads(raw) if raw else {}
    return data if isinstance(data, dict) else {}


def _parse_gsb_matches(data: dict, queried_domains: list[str]) -> dict[str, dict]:
    out = {d: {"listed": False, "threat_types": []} for d in queried_domains}
    for m in (data.get("matches") or []):
        if not isinstance(m, dict):
            continue
        raw_url = str(((m.get("threat") or {}).get("url")) or "")
        dom = _extract_host_from_url_or_domain(raw_url)
        tt = str(m.get("threatType") or "").strip()
        if dom in out:
            out[dom]["listed"] = True
            if tt and tt not in out[dom]["threat_types"]:
                out[dom]["threat_types"].append(tt)
    return out


def _parse_urlhaus_result(data: dict) -> dict:
    qs = str(data.get("query_status") or "").lower()
    if qs == "ok":
        url_count = int(data.get("url_count") or 0)
        urls = data.get("urls") or []
        online = sum(1 for u in urls if isinstance(u, dict) and str(u.get("url_status") or "").lower() == "online")
        if url_count == 0 and urls:
            url_count = len(urls)
        listed = url_count > 0
        return {"listed": listed, "url_count": url_count, "online_count": online}
    return {"listed": False, "url_count": 0, "online_count": 0}


def _parse_vt_result(data: dict) -> dict:
    if data.get("found") is False:
        return {"found": False, "malicious": 0, "suspicious": 0}
    attrs = ((data.get("data") or {}).get("attributes") or {})
    stats = attrs.get("last_analysis_stats") or {}
    mal = int(stats.get("malicious") or data.get("malicious") or 0)
    susp = int(stats.get("suspicious") or data.get("suspicious") or 0)
    return {"found": True, "malicious": mal, "suspicious": susp}


def check_leads_reputation(
    conn,
    domains: list[str],
    cfg: dict,
    *,
    env: Optional[dict] = None,
    gsb_fn: Optional[Callable[[list[str], str, int], dict]] = None,
    urlhaus_fn: Optional[Callable[[str, str, int], dict]] = None,
    vt_fn: Optional[Callable[[str, str, int], dict]] = None,
    deadline: Optional[float] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_epoch_fn: Callable[[], float] = time.time,
) -> tuple[dict[str, dict], dict, list[str]]:
    """Run optional read-only reputation lookups (GSB v4, URLhaus, VirusTotal v3).
    Silently skips any provider whose API key env var is not set. Caches results 24 h in DB."""
    scfg = _patrol_scfg(cfg)
    environ = env if env is not None else os.environ
    gsb_key = str(environ.get("GSB_API_KEY") or "").strip()
    urlhaus_key = str(environ.get("URLHAUS_AUTH_KEY") or "").strip()
    vt_key = str(environ.get("VT_API_KEY") or "").strip()
    now_epoch = now_epoch_fn()
    today_utc = dt.datetime.fromtimestamp(now_epoch, tz=dt.timezone.utc).date().isoformat()

    uniq_domains: list[str] = []
    for raw in domains:
        d = clean_domain(raw)
        if d and d not in uniq_domains and not is_reserved_domain(d):
            uniq_domains.append(d)

    results: dict[str, dict] = {d: {} for d in uniq_domains}
    errors: list[str] = []
    stats: dict[str, dict] = {
        "gsb": {"status": "skipped", "checked": 0, "cache_hits": 0, "hits": 0, "failed": 0},
        "urlhaus": {"status": "skipped", "checked": 0, "cache_hits": 0, "hits": 0, "failed": 0},
        "virustotal": {"status": "skipped", "checked": 0, "cache_hits": 0, "hits": 0, "failed": 0},
    }

    # Preload any fresh cached entries regardless of key presence
    for d in uniq_domains:
        for src in ("gsb", "urlhaus", "virustotal"):
            cached = _get_rep_cache(conn, d, src, now_epoch)
            if cached is not None:
                results[d][src] = cached
                stats[src]["cache_hits"] += 1
                if src in ("gsb", "urlhaus") and cached.get("listed"):
                    stats[src]["hits"] += 1
                elif src == "virustotal" and int(cached.get("malicious") or 0) > 0:
                    stats[src]["hits"] += 1

    # 1. Google Safe Browsing Lookup API v4 (batch up to 50 domains)
    if gsb_key and uniq_domains:
        gsb_uncached = [d for d in uniq_domains if "gsb" not in results[d]]
        if not gsb_uncached:
            stats["gsb"]["status"] = "cached"
        else:
            fetcher = gsb_fn or _default_fetch_gsb
            for i in range(0, len(gsb_uncached), 50):
                if deadline is not None and time.monotonic() >= deadline:
                    break
                batch = gsb_uncached[i : i + 50]
                try:
                    raw = fetcher(batch, gsb_key, 10)
                    parsed_map = _parse_gsb_matches(raw or {}, batch)
                    for d, res in parsed_map.items():
                        _set_rep_cache(conn, d, "gsb", res, now_epoch)
                        results[d]["gsb"] = res
                        stats["gsb"]["checked"] += 1
                        if res.get("listed"):
                            stats["gsb"]["hits"] += 1
                except Exception as exc:
                    stats["gsb"]["failed"] += len(batch)
                    errors.append(f"GSB lookup failed: {type(exc).__name__}: {_safe_err_text(exc, 120)}")
            stats["gsb"]["status"] = (
                "ok" if stats["gsb"]["failed"] == 0
                else ("partial" if stats["gsb"]["checked"] > 0 else "failed")
            )

    # 2. URLhaus host lookup (abuse.ch)
    if urlhaus_key and uniq_domains:
        uh_uncached = [d for d in uniq_domains if "urlhaus" not in results[d]]
        if not uh_uncached:
            stats["urlhaus"]["status"] = "cached"
        else:
            fetcher = urlhaus_fn or _default_fetch_urlhaus
            for idx, d in enumerate(uh_uncached):
                if deadline is not None and time.monotonic() >= deadline:
                    break
                if idx > 0:
                    sleep_fn(0.5)
                try:
                    raw = fetcher(d, urlhaus_key, 10)
                    res = _parse_urlhaus_result(raw or {})
                    _set_rep_cache(conn, d, "urlhaus", res, now_epoch)
                    results[d]["urlhaus"] = res
                    stats["urlhaus"]["checked"] += 1
                    if res.get("listed"):
                        stats["urlhaus"]["hits"] += 1
                except Exception as exc:
                    stats["urlhaus"]["failed"] += 1
                    errors.append(f"URLhaus ({d}): {type(exc).__name__}: {_safe_err_text(exc, 100)}")
            stats["urlhaus"]["status"] = (
                "ok" if stats["urlhaus"]["failed"] == 0
                else ("partial" if stats["urlhaus"]["checked"] > 0 else "failed")
            )

    # 3. VirusTotal domain report v3 (max 4/min, 450/day)
    if vt_key and uniq_domains:
        vt_uncached = [d for d in uniq_domains if "virustotal" not in results[d]]
        if not vt_uncached:
            stats["virustotal"]["status"] = "cached"
        else:
            vt_max_run = max(0, int(scfg.get("vt_max_per_run", 8)))
            vt_max_day = max(0, int(scfg.get("vt_max_per_day", 450)))
            vt_interval = max(0.0, float(scfg.get("vt_min_interval_seconds", 15.5)))
            counter_key = f"patrol_vt_daily_count:{today_utc}"
            try:
                daily_used = int(get_meta(conn, counter_key) or 0)
            except ValueError:
                daily_used = 0
            remaining_day = max(0, vt_max_day - daily_used)
            allowed = min(vt_max_run, remaining_day)
            if allowed == 0:
                stats["virustotal"]["status"] = "daily_limit"
                stats["virustotal"]["daily_used"] = daily_used
            else:
                fetcher = vt_fn or _default_fetch_vt
                last_vt_ts: Optional[float] = None
                for d in vt_uncached[:allowed]:
                    if deadline is not None and time.monotonic() >= deadline:
                        break
                    if last_vt_ts is not None and vt_interval > 0:
                        wait = vt_interval - (time.monotonic() - last_vt_ts)
                        if wait > 0:
                            if deadline is not None and (time.monotonic() + wait) >= deadline:
                                break
                            sleep_fn(wait)
                    last_vt_ts = time.monotonic()
                    try:
                        raw = fetcher(d, vt_key, 10)
                        daily_used += 1
                        set_meta(conn, counter_key, str(daily_used))
                        res = _parse_vt_result(raw or {})
                        _set_rep_cache(conn, d, "virustotal", res, now_epoch)
                        results[d]["virustotal"] = res
                        stats["virustotal"]["checked"] += 1
                        if int(res.get("malicious") or 0) > 0:
                            stats["virustotal"]["hits"] += 1
                    except urllib.error.HTTPError as exc:
                        stats["virustotal"]["failed"] += 1
                        if exc.code == 429:
                            errors.append("VirusTotal rate limit (HTTP 429) – pausing VT checks until next run")
                            break
                        errors.append(f"VirusTotal ({d}): HTTPError {exc.code}: {_safe_err_text(exc, 100)}")
                    except Exception as exc:
                        stats["virustotal"]["failed"] += 1
                        errors.append(f"VirusTotal ({d}): {type(exc).__name__}: {_safe_err_text(exc, 100)}")
                stats["virustotal"]["daily_used"] = daily_used
                stats["virustotal"]["status"] = (
                    "ok" if stats["virustotal"]["failed"] == 0 and stats["virustotal"]["checked"] > 0
                    else ("partial" if stats["virustotal"]["checked"] > 0 else ("failed" if stats["virustotal"]["failed"] > 0 else "skipped"))
                )

    conn.commit()
    return results, stats, errors


def score_and_correlate_lead(
    lead: dict,
    cfg: dict,
    intel_rows: list[dict],
    records: list[dict],
) -> dict:
    """Apply configurable passive signals, reputation hits & correlation with an explainable breakdown."""
    scfg = _patrol_scfg(cfg)
    brands = _brands(cfg)
    official = _official(cfg)
    flagged_sim = float(cfg.get("lookalike_flagged_similarity", 0.9))

    lead_dom = clean_domain(lead.get("domain", ""))
    in_signals = list(dict.fromkeys(lead.get("signals", [])))
    in_reasons = list(dict.fromkeys(lead.get("reasons", [])))

    # Brand-owned exclusion comes first (CNAME / NS / redirect target in official brand domains)
    bo_reason = detect_brand_owned(lead, official)
    if bo_reason:
        lead["signals"] = ["brand_owned"]
        lead["badges"] = ["Brand-owned"]
        lead["reasons"] = [bo_reason]
        lead["score_breakdown"] = [{
            "signal": "brand_owned",
            "label": "Brand-owned (excluded)",
            "points": 0,
            "reason": bo_reason,
        }]
        lead["excluded"] = True
        lead["score"] = 0
        return lead

    lead["excluded"] = False
    signals: list[str] = []
    reasons: list[str] = []
    breakdown: list[dict] = []
    badges: list[str] = []

    def _add(sig: str, label: str, points: float, reason: str, badge: Optional[str] = None) -> None:
        pts_int = int(round(points))
        if sig not in signals:
            signals.append(sig)
        if reason and reason not in reasons:
            reasons.append(reason)
        breakdown.append({
            "signal": sig,
            "label": label,
            "points": pts_int,
            "reason": reason,
        })
        if badge and badge not in badges:
            badges.append(badge)

    # Preserve discovery signals & reasons
    if "look_alike" in in_signals:
        la_reason = next(
            (r for r in in_reasons if "look-alike" in r.lower() or "lookalike" in r.lower()),
            f"Possible look-alike of {(lead.get('brand') or 'brand').upper()} (resolves in DNS)",
        )
        _add("look_alike", "Possible look-alike", scfg["look_alike"], la_reason)

    if "new_certificate" in in_signals:
        ct_reason = next(
            (r for r in in_reasons if "certificate" in r.lower()),
            f"New certificate naming '{lead.get('brand') or 'brand'}'",
        )
        _add("new_certificate", "New certificate", scfg["new_certificate"], ct_reason)

    # A1: Domain age bands
    age = lead.get("domain_age_days")
    if age is None and lead.get("created_on"):
        age = _domain_age_from_created(str(lead.get("created_on")))
    very_new_days = int(scfg.get("age_very_new_days", 7))
    new_days = int(scfg.get("age_new_days", 30))
    old_days = int(scfg.get("age_old_days", 1825))
    if age is not None:
        if age < very_new_days:
            unit = "day" if age == 1 else "days"
            _add(
                "very_new_domain",
                f"Registered < {very_new_days} days ago",
                scfg["age_very_new_points"],
                f"Very recently registered ({age} {unit} old)",
            )
        elif age < new_days:
            _add(
                "recently_registered",
                f"Registered {very_new_days}–{new_days} days ago",
                scfg["age_new_points"],
                f"Recently registered ({age} days old)",
            )
        elif age > old_days:
            years = age // 365
            _add(
                "long_registered_domain",
                "Long-registered domain (> 5 years)",
                scfg["age_old_points"],
                f"Long-registered domain ({years} years old) – lower likelihood of a fresh scam",
            )

    # A2: Parked / for-sale detection
    parked_reason = detect_parked(lead, scfg)
    if parked_reason:
        _add("parked_domain", "Parked domain", scfg["parked_points"], parked_reason, badge="Parked domain")

    # A4: Mail ready on a fresh domain (< 30 days)
    mx_max_age = int(scfg.get("mail_ready_max_age_days", 30))
    mx_list = [m for m in _norm_ns(lead.get("mx")) if m and m != "."]
    if mx_list and age is not None and age < mx_max_age:
        _add(
            "mail_ready",
            f"Mail ready (< {mx_max_age}d domain)",
            scfg["mail_ready_points"],
            f"MX records present ({mx_list[0]}) on {age}-day domain – can send phishing mail",
        )

    # A5: Risky TLD
    tld = _extract_tld(lead_dom)
    risky_tlds = {str(t).strip().lower().lstrip(".") for t in scfg.get("risky_tlds", []) if str(t).strip()}
    if tld and tld in risky_tlds:
        _add(
            "risky_tld",
            f"Risky TLD (.{tld})",
            scfg["risky_tld_points"],
            f"Uses higher-risk TLD (.{tld})",
        )

    # A5: Brand + scam keyword in domain name
    kw_hits = _detect_brand_scam_keywords(lead_dom, lead.get("brand", ""), scfg, brands)
    if kw_hits:
        _add(
            "brand_scam_keyword",
            "Brand + scam keyword in name",
            scfg["brand_scam_keyword_points"],
            f"Brand + scam keyword in domain name ({', '.join(kw_hits[:3])})",
        )

    # WHOIS privacy protection
    if lead.get("privacy_protected"):
        _add(
            "privacy_whois",
            "Hidden registrant",
            scfg["privacy_whois"],
            "WHOIS registrant hidden / privacy protected",
        )

    # Correlate against flagged stored records & intel domains
    flagged_by_ip: dict[str, list[tuple[str, str]]] = {}
    flagged_by_ns: dict[str, list[tuple[str, str]]] = {}
    flagged_domains: list[tuple[str, str]] = []

    for r in records:
        st = r.get("intel_status", "")
        if st not in FLAGGED_STATUSES:
            continue
        dom = clean_domain(r.get("domain", ""))
        if dom:
            flagged_domains.append((dom, st))
        ip = (r.get("ip") or "").strip()
        if ip and not _is_cdn(r.get("as_org", "")):
            flagged_by_ip.setdefault(ip, []).append((dom, st))
        for ns in _norm_ns(r.get("nameservers")):
            if not _is_generic_ns(ns):
                flagged_by_ns.setdefault(ns, []).append((dom, st))

    for row in intel_rows:
        if row.get("type") != "Domain":
            continue
        st = row.get("status", "")
        if st not in FLAGGED_STATUSES:
            continue
        dom = clean_domain(row.get("indicator", ""))
        if dom:
            flagged_domains.append((dom, st))
        ip = (row.get("ip") or "").strip()
        if ip and not _is_cdn(row.get("as_org", "")):
            flagged_by_ip.setdefault(ip, []).append((dom, st))

    lead_ip = (lead.get("ip") or "").strip()
    if lead_ip and not _is_cdn(lead.get("as_org", "")) and lead_ip in flagged_by_ip:
        peers = [(d, s) for d, s in flagged_by_ip[lead_ip] if d and d != lead_dom]
        if peers:
            uniq = list(dict.fromkeys(peers))[:3]
            peer_str = ", ".join(f"{d} [{s}]" for d, s in uniq)
            _add(
                "shared_ip_flagged",
                "Shared IP with reported domain",
                scfg["shared_ip_flagged"],
                f"Same server IP ({lead_ip}) as flagged domain: {peer_str}",
            )

    for ns in _norm_ns(lead.get("nameservers")):
        if not _is_generic_ns(ns) and ns in flagged_by_ns:
            peers = [(d, s) for d, s in flagged_by_ns[ns] if d and d != lead_dom]
            if peers:
                uniq = list(dict.fromkeys(peers))[:3]
                peer_str = ", ".join(f"{d} [{s}]" for d, s in uniq)
                _add(
                    "shared_ns_flagged",
                    "Shared NS with reported domain",
                    scfg["shared_ns_flagged"],
                    f"Same nameserver ({ns}) as flagged domain: {peer_str}",
                )
                break

    lead_sk = skeleton(label_of(lead_dom))
    for fdom, fst in flagged_domains:
        if fdom == lead_dom:
            continue
        fsk = skeleton(label_of(fdom))
        ratio = SequenceMatcher(None, lead_sk, fsk).ratio()
        if ratio >= flagged_sim:
            _add(
                "lookalike_of_flagged",
                "Close to reported domain",
                scfg["lookalike_of_flagged"],
                f"Close match ({ratio:.2f}) to flagged domain {fdom} [{fst}]",
            )
            break

    # B: Free reputation API signals (read-only lookup results)
    rep = lead.get("reputation") or {}
    gsb = rep.get("gsb") or {}
    if gsb.get("listed"):
        threats = ", ".join(gsb.get("threat_types") or []) or "malicious"
        _add(
            "gsb_malicious",
            "Google Safe Browsing",
            scfg["gsb_malicious_points"],
            f"Listed by Google Safe Browsing ({threats})",
            badge="Known malicious",
        )

    uh = rep.get("urlhaus") or {}
    if uh.get("listed"):
        cnt = int(uh.get("url_count") or 0)
        detail = f"{cnt} malicious URL(s)" if cnt > 0 else "malicious host"
        _add(
            "urlhaus_malicious",
            "URLhaus",
            scfg["urlhaus_malicious_points"],
            f"Listed by URLhaus ({detail})",
            badge="Known malicious",
        )

    vt = rep.get("virustotal") or {}
    vt_mal = int(vt.get("malicious") or 0)
    vt_high_th = int(scfg.get("vt_high_threshold", 3))
    vt_low_th = int(scfg.get("vt_low_threshold", 1))
    if vt_mal >= vt_high_th:
        _add(
            "vt_malicious_high",
            f"VirusTotal ({vt_high_th}+ vendors)",
            scfg["vt_high_points"],
            f"VirusTotal: {vt_mal} security vendors flagged domain as malicious",
        )
    elif vt_mal >= vt_low_th:
        _add(
            "vt_malicious_low",
            "VirusTotal (1–2 vendors)",
            scfg["vt_low_points"],
            f"VirusTotal: {vt_mal} security vendor(s) flagged domain as malicious",
        )

    # Preserve any reopened-after-dismissal note at top of reasons
    for r in in_reasons:
        if r.startswith("Changed after dismissal") and r not in reasons:
            reasons.insert(0, r)

    raw_total = sum(item["points"] for item in breakdown)
    lead["signals"] = signals
    lead["reasons"] = reasons
    lead["score_breakdown"] = breakdown
    lead["badges"] = badges
    lead["score"] = max(0, min(100, int(round(raw_total))))
    return lead


# ------------------------------------------------------------------ lead upsert
def upsert_lead(conn, lead: dict, now_ts: Optional[str] = None) -> dict:
    """Insert or update a patrol lead while preserving first_seen and officer decisions."""
    ts = now_ts or now_ist()
    dom = clean_domain(lead["domain"])
    existing = conn.execute("SELECT * FROM patrol_leads WHERE domain = ?", (dom,)).fetchone()

    signals = list(dict.fromkeys(lead.get("signals", [])))
    reasons = list(dict.fromkeys(lead.get("reasons", [])))
    ip = (lead.get("ip") or "").strip()
    asn = (lead.get("asn") or "").strip()
    registrar = (lead.get("registrar") or "").strip()
    created_on = (lead.get("created_on") or "").strip()
    nameservers = ", ".join(_norm_ns(lead.get("nameservers")))
    mx = ", ".join(_norm_ns(lead.get("mx")))
    cname = ", ".join(_norm_ns(lead.get("cname")))
    brand = (lead.get("brand") or "").strip().lower()
    score = float(lead.get("score") or 0)
    has_breakdown = "score_breakdown" in lead
    breakdown = list(lead.get("score_breakdown") or [])
    badges = list(dict.fromkeys(lead.get("badges") or []))
    reputation = lead.get("reputation") or {}

    if lead.get("excluded"):
        if not existing:
            return {"domain": dom, "action": "excluded", "status": "Brand-owned"}
        if (existing["status"] or "") == "Confirmed suspicious":
            return {"domain": dom, "action": "updated", "status": existing["status"]}
        conn.execute(
            """
            INSERT OR REPLACE INTO patrol_leads (
                domain, brand, signals_json, reasons_json, first_seen, last_seen,
                ip, asn, registrar, created_on, nameservers, mx, cname,
                score_breakdown_json, badges_json, reputation_json,
                status, status_by, status_at, status_note, score
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Brand-owned', ?, ?, ?, 0)
            """,
            (
                dom,
                brand or (existing["brand"] or ""),
                json.dumps(signals),
                json.dumps(reasons),
                existing["first_seen"],
                ts,
                ip or (existing["ip"] or ""),
                asn or (existing["asn"] or ""),
                registrar or (existing["registrar"] or ""),
                created_on or (existing["created_on"] or ""),
                nameservers or (existing["nameservers"] if "nameservers" in existing.keys() else ""),
                mx or (existing["mx"] if "mx" in existing.keys() else ""),
                cname or (existing["cname"] if "cname" in existing.keys() else ""),
                json.dumps(breakdown),
                json.dumps(badges or ["Brand-owned"]),
                json.dumps(reputation),
                existing["status_by"] or "",
                existing["status_at"] or "",
                existing["status_note"] if "status_note" in existing.keys() else "",
            ),
        )
        return {"domain": dom, "action": "excluded", "status": "Brand-owned"}

    if not existing:
        conn.execute(
            """
            INSERT INTO patrol_leads (
                domain, brand, signals_json, reasons_json, first_seen, last_seen,
                ip, asn, registrar, created_on, nameservers, mx, cname,
                score_breakdown_json, badges_json, reputation_json,
                status, status_by, status_at, status_note, score
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Unverified lead', '', '', '', ?)
            """,
            (
                dom, brand, json.dumps(signals), json.dumps(reasons), ts, ts,
                ip, asn, registrar, created_on, nameservers, mx, cname,
                json.dumps(breakdown), json.dumps(badges), json.dumps(reputation), score,
            ),
        )
        return {"domain": dom, "action": "inserted", "status": "Unverified lead"}

    first_seen = existing["first_seen"]
    old_ip = (existing["ip"] or "").strip()
    old_ns = ", ".join(_norm_ns(existing["nameservers"] if "nameservers" in existing.keys() else ""))
    new_ip = ip or old_ip
    new_ns = nameservers or old_ns
    new_asn = asn or (existing["asn"] or "")
    new_reg = registrar or (existing["registrar"] or "")
    new_created = created_on or (existing["created_on"] or "")
    new_mx = mx or (existing["mx"] if "mx" in existing.keys() else "")
    new_cname = cname or (existing["cname"] if "cname" in existing.keys() else "")
    new_brand = brand or (existing["brand"] or "")

    if has_breakdown:
        merged_signals = signals
        merged_reasons = reasons
        new_score = score
        new_breakdown = breakdown
        new_badges = badges
        old_rep = {}
        try:
            old_rep = json.loads(existing["reputation_json"] or "{}") if "reputation_json" in existing.keys() else {}
        except Exception:
            old_rep = {}
        new_rep = {**old_rep, **reputation} if isinstance(old_rep, dict) else reputation
    else:
        merged_signals = list(dict.fromkeys(json.loads(existing["signals_json"] or "[]") + signals))
        merged_reasons = list(dict.fromkeys(json.loads(existing["reasons_json"] or "[]") + reasons))
        new_score = max(float(existing["score"] or 0), score)
        try:
            new_breakdown = json.loads(existing["score_breakdown_json"] or "[]") if "score_breakdown_json" in existing.keys() else []
        except Exception:
            new_breakdown = []
        try:
            new_badges = json.loads(existing["badges_json"] or "[]") if "badges_json" in existing.keys() else []
        except Exception:
            new_badges = []
        try:
            new_rep = json.loads(existing["reputation_json"] or "{}") if "reputation_json" in existing.keys() else {}
        except Exception:
            new_rep = {}

    status = existing["status"] or "Unverified lead"
    status_by = existing["status_by"] or ""
    status_at = existing["status_at"] or ""
    status_note = existing["status_note"] if "status_note" in existing.keys() else ""
    action = "updated"

    if status == "Dismissed":
        ip_changed = bool(ip and old_ip and ip != old_ip)
        ns_changed = bool(nameservers and old_ns and nameservers != old_ns)
        if ip_changed or ns_changed:
            status = "Unverified lead"
            status_by = ""
            status_at = ""
            status_note = ""
            changes = []
            if ip_changed:
                changes.append(f"IP {old_ip} → {ip}")
            if ns_changed:
                changes.append(f"NS {old_ns} → {nameservers}")
            reopen_msg = f"Changed after dismissal ({'; '.join(changes)})"
            if reopen_msg not in merged_reasons:
                merged_reasons.insert(0, reopen_msg)
            action = "reopened"

    conn.execute(
        """
        INSERT OR REPLACE INTO patrol_leads (
            domain, brand, signals_json, reasons_json, first_seen, last_seen,
            ip, asn, registrar, created_on, nameservers, mx, cname,
            score_breakdown_json, badges_json, reputation_json,
            status, status_by, status_at, status_note, score
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            dom, new_brand, json.dumps(merged_signals), json.dumps(merged_reasons),
            first_seen, ts, new_ip, new_asn, new_reg, new_created, new_ns, new_mx, new_cname,
            json.dumps(new_breakdown), json.dumps(new_badges), json.dumps(new_rep),
            status, status_by, status_at, status_note, new_score,
        ),
    )
    return {"domain": dom, "action": action, "status": status}


# ---------------------------------------------------------------- orchestrator
def run_live_patrol(
    conn,
    cfg: dict,
    intel_rows: list[dict],
    records: list[dict],
    mode: str = "scheduled",
    quick_hours: Optional[int] = None,
    max_seconds: int = 480,
    fetch_fn: Optional[Callable[[str, int], list[dict]]] = None,
    pg_connect_fn: Optional[Callable[[], object]] = None,
    resolve_fn: Optional[Callable[[str], dict]] = None,
    whois_fn: Optional[Callable[[str], dict]] = None,
    geo_fn: Optional[Callable[[str], dict]] = None,
    rdap_fn: Optional[Callable[[str, int], dict]] = None,
    gsb_fn: Optional[Callable[[list[str], str, int], dict]] = None,
    urlhaus_fn: Optional[Callable[[str, str, int], dict]] = None,
    vt_fn: Optional[Callable[[str, str, int], dict]] = None,
    rep_env: Optional[dict] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict:
    """Execute one passive live patrol run and store results in patrol_runs + patrol_leads."""
    init(conn)
    started_at = now_ist()
    run_start = time.monotonic()
    deadline = run_start + max_seconds
    all_errors: list[str] = []
    source_stats: dict = {}

    if quick_hours is None:
        backfill_deadline = run_start + min(180.0, float(max_seconds) * 0.35)
        try:
            bf_stats, bf_errors = backfill_lead_hosting(
                conn,
                limit=150,
                geo_fn=geo_fn,
                rdap_fn=rdap_fn,
                deadline=backfill_deadline,
                sleep_fn=sleep_fn,
            )
            source_stats["backfill"] = bf_stats
            all_errors.extend(bf_errors)
        except Exception as exc:
            source_stats["backfill"] = {"checked": 0, "updated": 0, "failed": 0}
            all_errors.append(f"Backfill hosting failed: {type(exc).__name__}: {_safe_err_text(exc, 120)}")

    # Hard cap CT at 120 s total on full runs so DNS sweep is guaranteed to run.
    ct_deadline = (time.monotonic() + min(120.0, float(max_seconds))) if quick_hours is None else deadline

    leads: dict[str, dict] = {}
    try:
        leads, ct_stats, ct_errors = ct_watch(
            conn,
            cfg,
            quick_hours=quick_hours,
            deadline=ct_deadline,
            fetch_fn=fetch_fn,
            pg_connect_fn=pg_connect_fn,
            sleep_fn=sleep_fn,
        )
        source_stats["ct"] = ct_stats
        all_errors.extend(ct_errors)
    except Exception as exc:
        source_stats["ct"] = {"status": "failed", "leads_found": 0}
        all_errors.append(f"CT watch failed: {type(exc).__name__}: {str(exc)[:120]}")

    if quick_hours is None:
        try:
            leads, dns_stats, dns_errors = lookalike_sweep(
                conn,
                cfg,
                leads,
                deadline=deadline,
                resolve_fn=resolve_fn,
                whois_fn=whois_fn,
                geo_fn=geo_fn,
                rdap_fn=rdap_fn,
                sleep_fn=sleep_fn,
            )
            source_stats["dns"] = dns_stats
            all_errors.extend(dns_errors)
        except Exception as exc:
            source_stats["dns"] = {"status": "failed", "resolved": 0}
            all_errors.append(f"Look-alike sweep failed: {type(exc).__name__}: {str(exc)[:120]}")
    else:
        source_stats["dns"] = {"status": "skipped", "reason": "Quick CT-only check"}

    # Merge existing active leads on full runs so they are rescored under latest rules & reputation
    rescore_only: dict[str, dict] = {}
    if quick_hours is None:
        try:
            existing_rows = conn.execute(
                """
                SELECT * FROM patrol_leads
                WHERE status NOT IN ('Dismissed', 'Brand-owned')
                ORDER BY score DESC, first_seen DESC, domain ASC
                LIMIT 200
                """
            ).fetchall()
            for r in existing_rows:
                dom = clean_domain(r["domain"])
                if not dom or dom in leads:
                    continue
                rescore_only[dom] = {
                    "domain": dom,
                    "brand": r["brand"],
                    "signals": json.loads(r["signals_json"] or "[]"),
                    "reasons": json.loads(r["reasons_json"] or "[]"),
                    "first_seen": r["first_seen"],
                    "ip": r["ip"] or "",
                    "asn": r["asn"] or "",
                    "registrar": r["registrar"] or "",
                    "created_on": r["created_on"] or "",
                    "nameservers": r["nameservers"] if "nameservers" in r.keys() else "",
                    "mx": r["mx"] if "mx" in r.keys() else "",
                    "cname": r["cname"] if "cname" in r.keys() else "",
                    "privacy_protected": "privacy_whois" in json.loads(r["signals_json"] or "[]"),
                    "reputation": json.loads(r["reputation_json"] or "{}") if "reputation_json" in r.keys() else {},
                }
        except Exception as exc:
            all_errors.append(f"Rescore load failed: {type(exc).__name__}: {_safe_err_text(exc, 100)}")

    # First scoring pass (before optional reputation lookups)
    scored_this_run: dict[str, dict] = {}
    for dom, lead in leads.items():
        scored_this_run[dom] = score_and_correlate_lead(lead, cfg, intel_rows, records)
    rescored_existing: dict[str, dict] = {}
    for dom, lead in rescore_only.items():
        rescored_existing[dom] = score_and_correlate_lead(lead, cfg, intel_rows, records)

    # Optional reputation API lookups (top leads first: highest score, newest)
    if quick_hours is None:
        scfg = _patrol_scfg(cfg)
        top_n = max(1, int(scfg.get("reputation_top_n", 50)))
        combined = [
            l for l in list(scored_this_run.values()) + list(rescored_existing.values())
            if not l.get("excluded")
        ]
        combined.sort(
            key=lambda l: (
                -float(l.get("score") or 0),
                -(parse_ist_timestamp(str(l.get("first_seen") or "")) or dt.datetime.min.replace(tzinfo=IST)).timestamp(),
                clean_domain(l.get("domain", "")),
            )
        )
        top_domains = [clean_domain(l["domain"]) for l in combined[:top_n]]
        if top_domains:
            try:
                rep_map, rep_stats, rep_errors = check_leads_reputation(
                    conn,
                    top_domains,
                    cfg,
                    env=rep_env,
                    gsb_fn=gsb_fn,
                    urlhaus_fn=urlhaus_fn,
                    vt_fn=vt_fn,
                    deadline=deadline,
                    sleep_fn=sleep_fn,
                )
                source_stats["reputation"] = rep_stats
                all_errors.extend(rep_errors)
                for dom, rep_data in rep_map.items():
                    if not rep_data:
                        continue
                    target = scored_this_run.get(dom) or rescored_existing.get(dom)
                    if target is not None:
                        merged_rep = dict(target.get("reputation") or {})
                        merged_rep.update(rep_data)
                        target["reputation"] = merged_rep
                        rescore_item = score_and_correlate_lead(target, cfg, intel_rows, records)
                        if dom in scored_this_run:
                            scored_this_run[dom] = rescore_item
                        else:
                            rescored_existing[dom] = rescore_item
            except Exception as exc:
                source_stats["reputation"] = {"status": "failed"}
                all_errors.append(f"Reputation check failed: {type(exc).__name__}: {_safe_err_text(exc, 120)}")

    inserted = reopened = updated = excluded_brand_owned = 0
    for dom, scored in scored_this_run.items():
        res = upsert_lead(conn, scored, now_ts=started_at)
        if res["action"] == "inserted":
            inserted += 1
        elif res["action"] == "reopened":
            reopened += 1
        elif res["action"] == "excluded":
            excluded_brand_owned += 1
        else:
            updated += 1

    rescored_count = 0
    for dom, scored in rescored_existing.items():
        res = upsert_lead(conn, scored, now_ts=started_at)
        rescored_count += 1
        if res["action"] == "excluded":
            excluded_brand_owned += 1

    finished_at = now_ist()
    source_stats["leads"] = {
        "total_this_run": len(leads),
        "inserted": inserted,
        "updated": updated,
        "reopened": reopened,
        "excluded_brand_owned": excluded_brand_owned,
        "rescored": rescored_count,
    }
    conn.execute(
        """
        INSERT INTO patrol_runs (started_at, finished_at, mode, source_stats_json, errors_json)
        VALUES (?, ?, ?, ?, ?)
        """,
        (started_at, finished_at, mode, json.dumps(source_stats), json.dumps(all_errors)),
    )
    conn.commit()
    return {
        "started_at": started_at,
        "finished_at": finished_at,
        "mode": mode,
        "source_stats": source_stats,
        "errors": all_errors,
        "leads_found": len(leads),
        "inserted": inserted,
        "updated": updated,
        "reopened": reopened,
        "excluded_brand_owned": excluded_brand_owned,
        "rescored": rescored_count,
    }


# ----------------------------------------------------------------- API payload
def has_live_runs(conn) -> bool:
    row = conn.execute("SELECT COUNT(*) FROM patrol_runs").fetchone()
    return bool(row and row[0] > 0)


def _lead_severity(score: float) -> str:
    if score >= 75:
        return "Critical"
    if score >= 55:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def get_live_patrol_payload(
    conn,
    include_dismissed: bool = False,
    live_patrol_allowed: bool = True,
    cooldown_seconds_remaining: int = 0,
    brands_watched: int = 0,
    candidates_generated: int = 0,
) -> dict:
    """Return the GET /api/patrol?mode=live payload backed by patrol_runs + patrol_leads.
    Header stats always come from the latest FULL run (scheduled/full/github); quick checks
    (quick/manual) are surfaced separately under `last_quick_run` and never overwrite full stats."""
    init(conn)
    full_row = conn.execute(
        "SELECT * FROM patrol_runs WHERE mode IN ('scheduled', 'full', 'github') ORDER BY id DESC LIMIT 1"
    ).fetchone()
    quick_row = conn.execute(
        "SELECT * FROM patrol_runs WHERE mode IN ('quick', 'manual') ORDER BY id DESC LIMIT 1"
    ).fetchone()
    run_row = full_row or quick_row
    last_quick_run = None
    if quick_row:
        q_stats = json.loads(quick_row["source_stats_json"] or "{}")
        q_ct = q_stats.get("ct") or {}
        q_ts = quick_row["finished_at"] or quick_row["started_at"]
        q_hhmm = format_hhmm_ist(q_ts)
        q_certs = int(q_ct.get("certificates_scanned", 0))
        q_leads = int((q_stats.get("leads") or {}).get("total_this_run", q_ct.get("leads_found", 0)))
        last_quick_run = {
            "id": quick_row["id"],
            "started_at": quick_row["started_at"],
            "finished_at": quick_row["finished_at"],
            "hhmm": q_hhmm or "recent",
            "certificates_scanned": q_certs,
            "leads_found": q_leads,
            "summary": f"Quick check {q_hhmm.replace(' IST', '') if q_hhmm else 'recent'} – {q_certs} certificates",
        }
    last_run = None
    source_status: dict = {}
    errors: list[str] = []
    if run_row:
        stats_json = json.loads(run_row["source_stats_json"] or "{}")
        errors = json.loads(run_row["errors_json"] or "[]")
        last_run = {
            "id": run_row["id"],
            "started_at": run_row["started_at"],
            "finished_at": run_row["finished_at"],
            "mode": run_row["mode"],
            "source_stats": stats_json,
            "errors": errors,
        }
        source_status = {
            "ct": (stats_json.get("ct") or {}).get("status", "unknown"),
            "dns": (stats_json.get("dns") or {}).get("status", "unknown"),
        }
        if (stats_json.get("dns") or {}).get("whois_checked", 0) > 0:
            wf = (stats_json.get("dns") or {}).get("whois_failed", 0)
            wc = (stats_json.get("dns") or {}).get("whois_checked", 0)
            source_status["whois"] = "ok" if wf == 0 else ("partial" if wf < wc else "failed")
        else:
            source_status["whois"] = "skipped"

    if include_dismissed:
        rows = conn.execute("SELECT * FROM patrol_leads ORDER BY score DESC, first_seen DESC, domain ASC").fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM patrol_leads WHERE status NOT IN ('Dismissed', 'Brand-owned') ORDER BY score DESC, first_seen DESC, domain ASC"
        ).fetchall()

    # Load RDAP cache once for country-level hosting fallback on map
    rdap_cache_map: dict[str, tuple[str, str]] = {}
    try:
        for cr in conn.execute("SELECT ip, country, org FROM ip_rdap_cache").fetchall():
            rdap_cache_map[str(cr["ip"])] = (str(cr["country"] or "").upper(), str(cr["org"] or ""))
    except Exception:
        pass

    now_ist_dt = dt.datetime.now(IST)
    today_ist = now_ist_dt.date()
    cutoff_24h = now_ist_dt - dt.timedelta(hours=24)

    leads = []
    alerts = []
    lead_locations = []
    location_unknown_count = 0
    new_last_24h = 0
    higher_priority = 0
    by_type: dict[str, int] = {}
    for idx, r in enumerate(rows, 1):
        sigs = json.loads(r["signals_json"] or "[]")
        reasons = json.loads(r["reasons_json"] or "[]")
        try:
            breakdown = json.loads(r["score_breakdown_json"] or "[]") if "score_breakdown_json" in r.keys() else []
        except Exception:
            breakdown = []
        try:
            badges = json.loads(r["badges_json"] or "[]") if "badges_json" in r.keys() else []
        except Exception:
            badges = []
        try:
            rep = json.loads(r["reputation_json"] or "{}") if "reputation_json" in r.keys() else {}
        except Exception:
            rep = {}
        ip_val = (r["ip"] or "").strip()
        asn_val = (r["asn"] or "").strip()
        created_val = (r["created_on"] or "").strip()
        age_days = _domain_age_from_created(created_val, today=today_ist)

        country = ""
        country_code = ""
        city = ""
        lat = None
        lon = None
        as_org = asn_val

        if ip_val:
            g = geo.lookup(ip_val) or {}
            if g.get("lat") is not None and g.get("lon") is not None:
                country = str(g.get("country") or "")
                country_code = str(g.get("country_code") or "").upper()
                city = str(g.get("city") or "")
                lat = float(g["lat"])
                lon = float(g["lon"])
                as_org = str(g.get("as_org") or asn_val)
            else:
                cached = rdap_cache_map.get(ip_val)
                cc = (cached[0] if cached else "") or _country_from_asn_text(asn_val)
                if cached and cached[1]:
                    as_org = cached[1]
                if cc and cc in _COUNTRY_COORDS:
                    cname, clat, clon = _COUNTRY_COORDS[cc]
                    country = cname
                    country_code = cc
                    lat = clat
                    lon = clon

        score_int = int(round(float(r["score"] or 0)))
        lead = {
            "domain": r["domain"],
            "brand": r["brand"],
            "signals": sigs,
            "reasons": reasons,
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
            "ip": ip_val,
            "asn": asn_val,
            "registrar": r["registrar"],
            "created_on": created_val,
            "nameservers": r["nameservers"] if "nameservers" in r.keys() else "",
            "mx": r["mx"] if "mx" in r.keys() else "",
            "cname": r["cname"] if "cname" in r.keys() else "",
            "score_breakdown": breakdown,
            "badges": badges,
            "reputation": rep,
            "country": country,
            "country_code": country_code,
            "city": city,
            "lat": lat,
            "lon": lon,
            "domain_age_days": age_days,
            "status": r["status"],
            "status_by": r["status_by"],
            "status_at": r["status_at"],
            "status_note": r["status_note"] if "status_note" in r.keys() else "",
            "score": score_int,
        }
        leads.append(lead)

        if lead["status"] not in ("Dismissed", "Brand-owned"):
            fs_dt = parse_ist_timestamp(lead["first_seen"])
            if fs_dt and fs_dt >= cutoff_24h:
                new_last_24h += 1
            if score_int >= 40:
                higher_priority += 1
            if lat is not None and lon is not None:
                lead_locations.append({
                    "domain": lead["domain"],
                    "ip": ip_val,
                    "country": country,
                    "country_code": country_code,
                    "city": city,
                    "lat": lat,
                    "lon": lon,
                    "as_org": as_org,
                    "score": score_int,
                    "status": lead["status"],
                })
            else:
                location_unknown_count += 1

        primary = "look_alike" if "look_alike" in sigs else ("new_certificate" if "new_certificate" in sigs else "look_alike")
        by_type[primary] = by_type.get(primary, 0) + 1
        sev = _lead_severity(score_int)
        alerts.append(
            {
                "id": f"LEAD-{idx:03d}",
                "type": primary,
                "severity": sev,
                "title": f"Possible look-alike of {lead['brand'].upper()}" if "look_alike" in sigs else f"New certificate naming '{lead['brand']}'",
                "detail": "; ".join(reasons),
                "domain": lead["domain"],
                "detected_at": lead["last_seen"],
                "detected_before_complaint": True,
                "suggested_action": "Review lead – officer verification required",
                "signals": [
                    {"type": primary, "label": s.replace("_", " ").capitalize(), "severity": sev, "detail": ""}
                    for s in sigs
                ],
                "brand": lead["brand"],
            }
        )

    last_ts = last_run["finished_at"] or last_run["started_at"] if last_run else ""
    last_hhmm = format_hhmm_ist(last_ts)
    next_hhmm = next_hourly_ist(now_ist_dt)
    ct_stats = (last_run or {}).get("source_stats", {}).get("ct", {}) if last_run else {}
    dns_stats = (last_run or {}).get("source_stats", {}).get("dns", {}) if last_run else {}

    is_stale = False
    stale_note = ""
    if full_row:
        full_ts = full_row["finished_at"] or full_row["started_at"]
        full_dt = parse_ist_timestamp(full_ts)
        if full_dt and (now_ist_dt - full_dt) > dt.timedelta(hours=2):
            is_stale = True
            hhmm_short = format_hhmm_ist(full_ts).replace(" IST", "")
            stale_note = f"Live patrol has not updated since {hhmm_short} – check the runner"

    source_status_detail: dict[str, str] = {}
    if last_run:
        ct_q = int(ct_stats.get("keywords_queried", 0))
        ct_f = int(ct_stats.get("keywords_failed", 0))
        ct_certs = int(ct_stats.get("certificates_scanned", 0))
        if ct_stats.get("status") == "failed" or (ct_q > 0 and ct_f >= ct_q):
            source_status["ct"] = "unavailable"
            source_status_detail["ct"] = "Certificate source (crt.sh) unavailable this run – look-alike sweep continues"
        elif ct_f > 0:
            source_status_detail["ct"] = f"CT: {ct_f} of {ct_q} sources failed this run – retrying next hour"
        elif ct_q > 0:
            source_status_detail["ct"] = f"CT: {ct_q} of {ct_q} sources ok ({ct_certs} certs)"
        else:
            source_status_detail["ct"] = "CT: skipped this run"

        dns_checked = int(dns_stats.get("slice_checked", 0))
        dns_res = int(dns_stats.get("resolved", 0))
        if dns_checked > 0:
            source_status_detail["dns"] = f"DNS: {dns_checked:,} names checked ({dns_res} resolved)"
        else:
            source_status_detail["dns"] = f"DNS: {dns_stats.get('status', 'not checked yet')}"

        w_checked = int(dns_stats.get("whois_checked", 0))
        w_failed = int(dns_stats.get("whois_failed", 0))
        if w_checked > 0:
            source_status_detail["whois"] = f"WHOIS: {w_checked - w_failed} of {w_checked} ok"
        else:
            source_status_detail["whois"] = "WHOIS: idle (runs only for resolving domains)"

    cert_source_status = source_status.get("ct", "unknown")

    return {
        "generated_at": last_ts or now_ist(),
        "mode": "live",
        "source": "Public Certificate Transparency (crt.sh) + passive DNS/WHOIS/RDAP",
        "last_run": last_run,
        "last_quick_run": last_quick_run,
        "last_checked_hhmm": last_hhmm or "Not checked yet",
        "next_expected_hhmm": next_hhmm,
        "is_stale": is_stale,
        "stale_note": stale_note,
        "source_status": source_status,
        "source_status_detail": source_status_detail,
        "errors": errors,
        "live_patrol_allowed": live_patrol_allowed,
        "cooldown_seconds_remaining": max(0, int(cooldown_seconds_remaining)),
        "leads": leads,
        "lead_locations": lead_locations,
        "location_unknown_count": location_unknown_count,
        "alerts": alerts,
        "stats": {
            "total_alerts": sum(1 for l in leads if l["status"] not in ("Dismissed", "Brand-owned")),
            "before_complaint": sum(1 for l in leads if l["status"] not in ("Dismissed", "Brand-owned")),
            "critical": sum(1 for l in leads if l["status"] not in ("Dismissed", "Brand-owned") and l["score"] >= 75),
            "new_last_24h": new_last_24h,
            "higher_priority": higher_priority,
            "cert_source_status": cert_source_status,
            "by_type": by_type,
            "new_domains_scanned": int(dns_stats.get("slice_checked", 0)),
            "candidates_generated": candidates_generated or int(dns_stats.get("total_candidates", 0)),
            "brands_watched": brands_watched,
            "certificates_scanned": int(ct_stats.get("certificates_scanned", 0)),
        },
        "pre_complaint_sites": [],
        "note": "Passive patrol of public metadata only. Every finding is an unverified lead for officer review, not proof of fraud.",
    }
