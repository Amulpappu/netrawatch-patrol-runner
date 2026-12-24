"""Hosting geolocation - IP -> country, city, hosting provider (ASN).

Uses local DB-IP Lite databases (free, CC BY 4.0), so no IP ever leaves
the machine. In offline demo mode, data/sample_hosting.csv supplies clearly
labelled SAMPLE locations for the synthetic .test domains.

IMPORTANT: the location is where the SERVER is hosted, not where the
offender is. Use it to route takedown / preservation requests to providers.
"""
import csv
import ipaddress
import os
from functools import lru_cache

BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
CITY_DB = os.path.join(BASE, "geo", "dbip-city-lite.mmdb")
ASN_DB = os.path.join(BASE, "geo", "dbip-asn-lite.mmdb")
SAMPLE_CSV = os.path.join(BASE, "sample_hosting.csv")
SOURCE = "DB-IP Lite (CC BY 4.0)"
SAMPLE_SOURCE = "Sample location (demo)"
NOT_AVAILABLE = {"geo_status": "Not available"}


@lru_cache(maxsize=2)
def _reader(path: str):
    try:
        import maxminddb  # pip install maxminddb
        return maxminddb.open_database(path) if os.path.exists(path) else None
    except Exception:
        return None


def _name(node: dict | None) -> str:
    if not node:
        return ""
    names = node.get("names") or {}
    return names.get("en") or next(iter(names.values()), "")


def lookup(ip: str | None) -> dict:
    """Return geo + ASN for a public IP. Never raises."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return dict(NOT_AVAILABLE)
    if not addr.is_global:  # private, loopback, documentation ranges, etc.
        return dict(NOT_AVAILABLE)
    city_r, asn_r = _reader(CITY_DB), _reader(ASN_DB)
    if city_r is None and asn_r is None:
        return dict(NOT_AVAILABLE)
    out = {"ip": str(addr), "geo_source": SOURCE}
    try:
        c = city_r.get(str(addr)) if city_r else None
        if c:
            loc = c.get("location") or {}
            subs = c.get("subdivisions") or [{}]
            out.update(country=_name(c.get("country")),
                       country_code=(c.get("country") or {}).get("iso_code", ""),
                       city=_name(c.get("city")), region=_name(subs[0]),
                       lat=loc.get("latitude"), lon=loc.get("longitude"))
        a = asn_r.get(str(addr)) if asn_r else None
        if a:
            out.update(asn=a.get("autonomous_system_number"),
                       as_org=a.get("autonomous_system_organization", ""))
    except Exception:
        return dict(NOT_AVAILABLE)
    if len(out) == 2:  # nothing found
        return dict(NOT_AVAILABLE)
    return out


@lru_cache(maxsize=1)
def _samples() -> dict:
    if not os.path.exists(SAMPLE_CSV):
        return {}
    with open(SAMPLE_CSV, newline="", encoding="utf-8") as f:
        rows = {}
        for r in csv.DictReader(f):
            r["lat"], r["lon"] = float(r["lat"]), float(r["lon"])
            r["asn"] = int(r["asn"]) if r.get("asn") else None
            r["geo_source"] = SAMPLE_SOURCE
            rows[r.pop("domain").lower()] = r
        return rows


def sample_for(domain: str) -> dict:
    """Demo-mode location for a synthetic domain, or Not available."""
    s = _samples().get((domain or "").lower())
    return dict(s) if s else dict(NOT_AVAILABLE)


def add_same_server(records: list[dict]) -> None:
    """Fill same_server_domains: other domains sharing this record's IP."""
    by_ip: dict[str, set] = {}
    for r in records:
        if r.get("ip"):
            by_ip.setdefault(r["ip"], set()).add(r["domain"])
    for r in records:
        r["same_server_domains"] = sorted(by_ip.get(r.get("ip"), set()) - {r["domain"]}) if r.get("ip") else []
