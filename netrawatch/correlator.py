"""Step 2 - Correlate indicators with the local intelligence database.

Gives every indicator one status:
New / Previously Reported / Blacklisted / Under Monitoring /
Previously Actioned / Whitelisted or Benign
and finds look-alike, typo and TLD-variation domains.
"""
import csv
from difflib import SequenceMatcher

HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})
STATUS_PRIORITY = ["Blacklisted", "Previously Actioned", "Previously Reported", "Under Monitoring", "Whitelisted or Benign"]


def normalise(kind: str, value: str) -> str:
    v = value.strip().lower()
    if kind == "Domain":
        v = v.removeprefix("www.")
    if kind == "URL":
        v = v.removeprefix("https://").removeprefix("http://").removeprefix("www.").rstrip("/")
    return v


def label_of(domain: str) -> str:
    """'secure-sbi-kyc.co.in' -> 'secure-sbi-kyc' (the part people try to copy)."""
    parts = domain.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "org", "gov", "net", "ac") and parts[-1] == "in":
        return parts[-3]
    return parts[-2] if len(parts) >= 2 else domain


def skeleton(s: str) -> str:
    return s.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w").replace("-", "")


class IntelDB:
    def __init__(self, path: str):
        self.rows = []
        with open(path, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                r["norm"] = normalise(r["type"], r["indicator"])
                self.rows.append(r)
        self.by_value = {}
        for r in self.rows:
            self.by_value.setdefault(r["norm"], []).append(r)
        self.domains = [r for r in self.rows if r["type"] == "Domain"]

    def lookup(self, kind: str, value: str) -> dict:
        norm = normalise(kind, value)
        hits = list(self.by_value.get(norm, []))
        if kind == "URL":  # URL inherits its domain's record
            from .extractor import host_of
            hits += self.by_value.get(host_of("http://" + norm), [])
        if not hits:
            return {"status": "New", "matches": []}
        hits.sort(key=lambda r: STATUS_PRIORITY.index(r["status"]) if r["status"] in STATUS_PRIORITY else 99)
        return {"status": hits[0]["status"], "matches": hits}

    def related_domains(self, domain: str, brands: list[str], threshold: float) -> list[dict]:
        """Look-alikes, typos and TLD variations of known/brand domains."""
        out = []
        lab = label_of(domain)
        sk = skeleton(lab)
        for r in self.domains:
            known = r["norm"]
            if known == domain:
                continue
            klab = label_of(known)
            if klab == lab:
                out.append({"kind": "TLD variation", "of": known, "status": r["status"], "score": 1.0})
                continue
            ratio = SequenceMatcher(None, sk, skeleton(klab)).ratio()
            if ratio >= threshold:
                out.append({"kind": "Typo / look-alike", "of": known, "status": r["status"], "score": round(ratio, 2)})
        for b in brands:
            tokens = [t for t in sk.replace("_", "-").split("-") if t] or [sk]
            if lab == b:
                continue  # the real brand itself
            best = max([SequenceMatcher(None, skeleton(t), b).ratio() for t in tokens + [sk]])
            if b in sk or best >= threshold:
                out.append({"kind": "Brand look-alike", "of": b, "status": "Protected brand", "score": round(max(best, 0.9 if b in sk else best), 2)})
        return out


def blacklist_fields(hit: dict, related: list[dict], intel_available: bool = True) -> dict:
    """Section (f): Confirmed Blacklisted / Reported / Suspected / Not Found / Unknown.
    A blacklist match is an intelligence indicator, never by itself a finding of fraud."""
    m = hit["matches"][0] if hit.get("matches") else {}
    st = hit.get("status", "New")
    conf = (m.get("confidence") or "").capitalize()
    if not intel_available:
        label = "Unknown"
    elif st == "Blacklisted":
        label = "Confirmed Blacklisted" if conf == "High" else "Reported"
    elif st in ("Previously Reported", "Previously Actioned"):
        label = "Reported"
    elif st == "Under Monitoring" or any(r.get("status") in ("Blacklisted", "Previously Actioned") for r in related):
        label = "Suspected"
    else:
        label = "Not Found"
    rel_bl = sorted({r["of"] for r in related if r.get("status") in ("Blacklisted", "Previously Actioned")})
    return {
        "blacklist_status": label,
        "blacklist_source": m.get("source", ""),
        "blacklist_date": m.get("date", ""),
        "blacklist_reason": m.get("category", ""),
        "blacklist_confidence": conf,
        "previous_action": st == "Previously Actioned",
        "related_blacklisted": rel_bl,
    }
