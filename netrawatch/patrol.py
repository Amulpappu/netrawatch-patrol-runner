"""Proactive Patrol - find scam infrastructure BEFORE complaints arrive.

Five passive hunters, all using public information only (never log in,
never join private groups, never pay):

1. look_alike_hunter   - generate typo/keyword variants of protected brands and
                         find which ones were just registered
2. cert_alarm          - watch Certificate Transparency logs for new HTTPS
                         certificates containing brand / scam keywords
3. sibling_finder      - link new sites to known scams by shared IP, page
                         template, UPI ID, phone or Telegram
4. mule_watch          - UPI IDs / bank accounts that repeat across complaints,
                         the intel DB or new sites -> freeze priority
5. comeback_detector   - new or reported domains that are variants of domains
                         already blacklisted / taken down

Demo mode reads data/patrol/*.sample files. Live mode resolves candidates in
DNS and queries crt.sh (public CT search) with short timeouts.
"""
import csv
import datetime as dt
import json
import os
import re
import socket
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from difflib import SequenceMatcher

from .correlator import label_of, skeleton
from .enrich import IST, now_ist
from .money import inr

BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
NEW_DOMAINS = os.path.join(BASE, "patrol", "new_domains_sample.csv")
CT_LOG = os.path.join(BASE, "patrol", "ct_log_sample.jsonl")
HOMO = {"o": "0", "i": "1", "l": "1", "e": "3", "a": "4", "s": "5", "m": "rn"}
SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


# ----------------------------------------------------------------- helpers
def _load_new_domains() -> list[dict]:
    if not os.path.exists(NEW_DOMAINS):
        return []
    rows = []
    with open(NEW_DOMAINS, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            days = int(r.pop("registered_days_ago") or 0)
            r["registered_on"] = (dt.datetime.now(IST).date() - dt.timedelta(days=days)).isoformat()
            r["age_days"] = days
            r["lat"], r["lon"] = float(r["lat"]), float(r["lon"])
            r["has_login_form"] = r["has_login_form"] == "yes"
            r["has_payment"] = r["has_payment"] == "yes"
            rows.append(r)
    return rows


def _load_ct() -> list[dict]:
    if not os.path.exists(CT_LOG):
        return []
    out = []
    now = dt.datetime.now(IST)
    with open(CT_LOG, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                e = json.loads(line)
                e["logged_at"] = (now - dt.timedelta(hours=e.pop("logged_hours_ago", 0))).strftime("%Y-%m-%d %H:%M IST")
                out.append(e)
    return out


def _tokens(label: str) -> list[str]:
    return [t for t in re.split(r"[-_.]", label) if t]


def _brands(cfg: dict) -> list[str]:
    return sorted(set(cfg.get("protected_brands", [])) | set(cfg.get("patrol", {}).get("extra_brands", [])))


def _official(cfg: dict) -> set[str]:
    return {d.lower() for d in cfg.get("patrol", {}).get("official_domains", [])}


def _is_cdn(as_org: str) -> bool:
    return any(w in (as_org or "").lower() for w in ("cdn", "cloudflare", "akamai", "fastly", "cloudfront"))


def _alert(kind, severity, title, detail, domain="", **kw) -> dict:
    a = {"id": f"{kind}:{domain or title}"[:120], "type": kind, "severity": severity, "title": title,
         "detail": detail, "domain": domain, "detected_at": now_ist()}
    a.update(kw)
    return a


# ------------------------------------------------- 1. look-alike generator
def look_alike_candidates(brand: str, keywords: list[str], tlds: list[str]) -> set[str]:
    labels = {brand}
    for k in keywords:
        labels |= {f"{brand}-{k}", f"{k}-{brand}", f"{brand}{k}", f"{brand}-{k}-online", f"online{brand}-{k}"}
    # typo variants of the brand itself
    for i in range(len(brand)):
        labels.add(brand[:i] + brand[i + 1:])                    # omission
        labels.add(brand[:i] + brand[i] + brand[i:])             # duplication
        if i < len(brand) - 1:
            labels.add(brand[:i] + brand[i + 1] + brand[i] + brand[i + 2:])  # swap
        if brand[i] in HOMO:
            labels.add(brand[:i] + HOMO[brand[i]] + brand[i + 1:])  # homoglyph
    labels = {l for l in labels if len(l) >= 3}
    return {f"{l}.{t}" for l in labels for t in tlds}


def _resolves(domain: str) -> bool:
    try:
        socket.setdefaulttimeout(2)
        socket.gethostbyname(domain)
        return True
    except Exception:
        return False


def look_alike_hunter(cfg: dict, new_domains: list[dict], live: bool) -> tuple[list[dict], dict]:
    p = cfg.get("patrol", {})
    brands, official = _brands(cfg), _official(cfg)
    cands: dict[str, str] = {}
    for b in brands:
        for c in look_alike_candidates(b, p.get("look_alike_keywords", []), p.get("look_alike_tlds", ["com", "in"])):
            cands.setdefault(c, b)
    alerts, seen = [], set()
    nd_by_domain = {r["domain"].lower(): r for r in new_domains}

    def add(domain, brand, how, nd=None):
        if domain in seen or domain in official:
            return
        seen.add(domain)
        age = nd["age_days"] if nd else None
        sev = "Critical" if nd and nd["has_login_form"] and (age or 99) <= 3 else "High" if nd else "Medium"
        why = [f"variant of protected brand '{brand}' ({how})"]
        if nd:
            why.append(f"registered {age} day(s) ago via {nd['registrar']}")
            if nd["has_login_form"]:
                why.append("page has a login form")
            if nd["has_payment"]:
                why.append("page asks for payment")
        alerts.append(_alert("look_alike", sev, f"New look-alike of {brand.upper()}: {domain}", "; ".join(why),
                             domain, brand=brand, site=nd, suggested_action="Verify page → draft notice to registrar"))

    # exact hits from the generator
    for d, nd in nd_by_domain.items():
        if d in cands:
            add(d, cands[d], "generated variant", nd)
    # fuzzy hits: new domains that contain or closely resemble a brand token
    for d, nd in nd_by_domain.items():
        toks = [skeleton(t) for t in _tokens(label_of(d))]
        for b in brands:
            if any(t == b or (len(b) >= 4 and SequenceMatcher(None, t, b).ratio() >= 0.8) for t in toks) or (len(b) >= 4 and b in skeleton(label_of(d))):
                add(d, b, "brand token in name", nd)
                break
    live_checked = 0
    if live:  # resolve a bounded sample of generated names in DNS
        sample = sorted(cands)[:400]
        with ThreadPoolExecutor(max_workers=32) as ex:
            for d, ok in zip(sample, ex.map(_resolves, sample)):
                live_checked += 1
                if ok:
                    add(d, cands[d], "generated variant resolves in DNS")
    return alerts, {"candidates_generated": len(cands), "brands_watched": len(brands), "live_dns_checked": live_checked}


# ------------------------------------------- 2. certificate transparency
def _crtsh(keyword: str, hours: int = 48) -> list[dict]:
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%{keyword}%", "output": "json", "exclude": "expired"})
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            rows = json.loads(r.read() or b"[]")
    except Exception:
        return []
    cutoff = dt.datetime.utcnow() - dt.timedelta(hours=hours)
    out = []
    for row in rows[:500]:
        try:
            ts = dt.datetime.fromisoformat(row["entry_timestamp"].split(".")[0])
        except Exception:
            continue
        if ts >= cutoff:
            out.append({"logged_at": ts.strftime("%Y-%m-%d %H:%M UTC"), "issuer": row.get("issuer_name", ""),
                        "domains": sorted({d.strip().lower() for d in row.get("name_value", "").split("\n") if d.strip()})})
    return out


def cert_alarm(cfg: dict, live: bool) -> tuple[list[dict], dict]:
    p = cfg.get("patrol", {})
    kws = [k.lower() for k in p.get("ct_keywords", [])]
    official = _official(cfg)
    entries = _load_ct()
    if live:
        for k in kws[:6]:
            entries += _crtsh(k)
    alerts, seen = [], set()
    for e in entries:
        hits = []
        for d in e["domains"]:
            d = d.lower().removeprefix("*.").removeprefix("www.")
            if d in official or any(d.endswith("." + o) for o in official):
                continue
            k = next((k for k in kws if k in d), None)
            if k and d not in seen:
                seen.add(d)
                hits.append((d, k))
        for d, k in hits:
            sev = "High" if any(w in d for w in ("kyc", "refund", "verify", "update", "challan")) else "Medium"
            alerts.append(_alert("new_certificate", sev, f"New HTTPS certificate for {d}",
                                 f"Certificate logged {e['logged_at']} by {e['issuer']}; name contains '{k}'. "
                                 "Scam sites need a certificate before the SMS link is sent.",
                                 d, keyword=k, issuer=e["issuer"], logged_at=e["logged_at"],
                                 suggested_action="Watch – check page as soon as it goes live"))
    return alerts, {"certificates_scanned": len(entries), "keywords": kws}


# ----------------------------------------------------- 3. sibling finder
def sibling_finder(records: list[dict], new_domains: list[dict], indicators: list[dict]) -> list[dict]:
    risky = {r["complaint_id"]: r for r in records if r.get("risk_level") in ("Critical", "High", "Medium")}
    by_ip = {}
    for r in risky.values():
        if r.get("ip") and not _is_cdn(r.get("as_org", "")):  # shared CDN IPs are not evidence
            by_ip.setdefault(r["ip"], []).append(r)
    ids = {}  # UPI / phone / Telegram seen in risky complaints
    for i in indicators:
        if i["complaint_id"] in risky and i["type"] in ("UPI ID", "Phone", "Telegram"):
            ids.setdefault(i["value"].lower(), (i["type"], risky[i["complaint_id"]]))
    tpl = {}
    for nd in new_domains:
        tpl.setdefault(nd["template_hash"], []).append(nd["domain"])
    alerts = []
    for nd in new_domains:
        links = [f"same server {nd['ip']} as {r['domain']} (complaint {r['complaint_id']}, {r['risk_level']})"
                 for r in by_ip.get(nd["ip"], [])]
        for key in ("upi_ids", "phones", "telegram"):
            v = (nd.get(key) or "").strip().lower()
            if v in ids:
                t, r = ids[v]
                links.append(f"same {t} {v} as complaint {r['complaint_id']} ({r['domain']})")
        twins = [d for d in tpl.get(nd["template_hash"], []) if d != nd["domain"]]
        if links and twins:
            links.append(f"identical page template ({nd['template_hash']}) as {', '.join(twins)}")
        if links:
            strong = any(" UPI ID " in l or " Telegram " in l or " Phone " in l for l in links)
            alerts.append(_alert("sibling", "Critical" if strong and nd["has_payment"] else "High", f"Unreported sibling of a known scam: {nd['domain']}",
                                 "; ".join(dict.fromkeys(links)), nd["domain"], site=nd,
                                 suggested_action="Add to the same case → include in notice"))
    return alerts


# --------------------------------------------------------- 4. mule watch
def mule_watch(records: list[dict], indicators: list[dict], intel_rows: list[dict], new_domains: list[dict]) -> list[dict]:
    pay_types = {"UPI ID", "Bank Account"}
    seen: dict[str, dict] = {}
    rec_by_id = {r["complaint_id"]: r for r in records}
    for i in indicators:
        if i["type"] in pay_types:
            k = i["value"].lower()
            s = seen.setdefault(k, {"type": i["type"], "value": i["value"], "complaints": set(), "sources": []})
            s["complaints"].add(i["complaint_id"])
    intel = {r["indicator"].lower(): r for r in intel_rows if r["type"] in pay_types}
    on_sites = {}
    for nd in new_domains:
        if nd.get("upi_ids"):
            on_sites.setdefault(nd["upi_ids"].lower(), []).append(nd["domain"])
    alerts = []
    for k, s in seen.items():
        reasons = []
        if len(s["complaints"]) > 1:
            reasons.append(f"used in {len(s['complaints'])} complaints")
        if k in intel:
            reasons.append(f"already in intel DB as {intel[k]['status']} ({intel[k]['source']})")
        if k in on_sites:
            reasons.append(f"now shown on new site {', '.join(on_sites[k])} – gang is still collecting")
        if not reasons:
            continue
        amount = sum(rec_by_id.get(c, {}).get("amount_lost_inr", 0) for c in s["complaints"])
        sev = "Critical" if k in on_sites or (len(s["complaints"]) > 1 and amount >= 100000) else "High"
        alerts.append(_alert("mule_account", sev, f"Mule {s['type']} active: {s['value']}",
                             "; ".join(reasons) + (f"; {inr(amount)} linked" if amount else ""),
                             s["value"], indicator_type=s["type"], complaints=sorted(s["complaints"]),
                             amount_linked_inr=amount,
                             suggested_action="Freeze request to bank nodal officer (1930 / NCRP route)"))
    return alerts


# --------------------------------------------------- 5. comeback detector
def comeback_detector(records: list[dict], intel_rows: list[dict], new_domains: list[dict]) -> list[dict]:
    dead = [r for r in intel_rows if r["type"] == "Domain" and r["status"] in ("Previously Actioned", "Blacklisted")]
    candidates = [(r["domain"], f"complaint {r['complaint_id']}") for r in records if "." in r.get("domain", "")]
    candidates += [(nd["domain"], "new registration") for nd in new_domains]
    alerts, seen = [], set()
    for d, where in candidates:
        for x in dead:
            old = x["indicator"].lower()
            if d == old or d in seen:
                continue
            a, b = label_of(d), label_of(old)
            ta, tb = _tokens(a), _tokens(b)
            same_stem = len(ta[0]) >= 5 and ta[0] == tb[0]
            close = SequenceMatcher(None, skeleton(a), skeleton(b)).ratio() >= 0.8
            if same_stem or close:
                seen.add(d)
                actioned = x["status"] == "Previously Actioned"
                sev = "Critical" if actioned else "High"
                title = f"Comeback of taken-down site: {d}" if actioned else f"New variant of blacklisted site: {d}"
                alerts.append(_alert("comeback", sev, title,
                                     f"{d} ({where}) is a variant of {old}, {x['status']} on {x['date']} ({x['source']}). "
                                     "Taken-down gangs re-register near-identical names.",
                                     d, previous_domain=old, previous_status=x["status"],
                                     suggested_action="Fast-track notice citing the earlier action"))
                break
    return alerts


# ------------------------------------------------------------- merging
TYPE_ORDER = ["comeback", "look_alike", "sibling", "new_certificate", "mule_account"]
SIGNAL_LABEL = {"look_alike": "Look-alike of protected brand", "new_certificate": "New HTTPS certificate",
                "sibling": "Linked to a reported scam", "comeback": "Variant of blacklisted / taken-down domain",
                "mule_account": "Mule payment identifier"}


def _merge(alerts: list[dict]) -> list[dict]:
    """One alert per site (or per payment ID), listing every signal that fired."""
    groups: dict[str, list[dict]] = {}
    for a in alerts:
        groups.setdefault(a["domain"].lower() or a["id"], []).append(a)
    out = []
    for key, items in groups.items():
        items.sort(key=lambda a: (SEV_RANK.get(a["severity"], 9), TYPE_ORDER.index(a["type"])))
        lead = dict(items[0])
        lead["signals"] = [{"type": a["type"], "label": SIGNAL_LABEL[a["type"]], "severity": a["severity"],
                            "detail": a["detail"]} for a in items]
        # two or more independent signals on a brand-new site -> escalate one level
        if len({a["type"] for a in items}) >= 3 and lead["severity"] == "High":
            lead["severity"] = "Critical"
        lead["id"] = f"PAT-{len(out) + 1:03d}"
        for extra in items[1:]:
            for k, v in extra.items():
                lead.setdefault(k, v)
        out.append(lead)
    return out


# ------------------------------------------------------------- run all
def run_patrol(records: list[dict], indicators: list[dict], intel_rows: list[dict], cfg: dict, live: bool = False) -> dict:
    new_domains = _load_new_domains()
    complained = {r.get("domain", "").lower() for r in records}
    la, la_stats = look_alike_hunter(cfg, new_domains, live)
    ct, ct_stats = cert_alarm(cfg, live)
    alerts = la + ct + sibling_finder(records, new_domains, indicators) + mule_watch(records, indicators, intel_rows, new_domains) \
        + comeback_detector(records, intel_rows, new_domains)
    alerts = _merge(alerts)
    for a in alerts:
        a["detected_before_complaint"] = a["type"] != "mule_account" and bool(a["domain"]) and a["domain"].lower() not in complained
    alerts.sort(key=lambda a: (SEV_RANK.get(a["severity"], 9), not a["detected_before_complaint"], -len(a["signals"]), a["type"]))
    for n, a in enumerate(alerts, 1):
        a["id"] = f"PAT-{n:03d}"
    sites = [{k: nd[k] for k in ("domain", "ip", "country", "country_code", "city", "lat", "lon", "as_org", "registered_on", "age_days")}
             for nd in new_domains if any(a["domain"] == nd["domain"] for a in alerts)]
    by_type = {}
    for a in alerts:
        by_type[a["type"]] = by_type.get(a["type"], 0) + 1
    return {
        "generated_at": now_ist(),
        "mode": "live" if live else "offline demo",
        "source": "Public DNS + crt.sh (live)" if live else "Sample patrol feeds (demo)",
        "alerts": alerts,
        "stats": {"total_alerts": len(alerts),
                  "before_complaint": sum(a["detected_before_complaint"] for a in alerts),
                  "critical": sum(a["severity"] == "Critical" for a in alerts),
                  "by_type": by_type, "new_domains_scanned": len(new_domains), **la_stats, **ct_stats},
        "pre_complaint_sites": sites,
        "note": "Passive patrol of public data only. Every alert is a lead for officer verification, not proof.",
    }
