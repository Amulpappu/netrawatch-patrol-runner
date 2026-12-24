"""Step 3 - Domain intelligence and website evidence (passive only).

Every lookup is optional: if a library is missing, the network is off,
or the site blocks us, the reason is RECORDED instead of crashing.
The system never logs in, never submits forms and never pays.
"""
import datetime as dt
import hashlib
import os
import socket
import ssl

IST = dt.timezone(dt.timedelta(hours=5, minutes=30))


def now_ist() -> str:
    return dt.datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S IST")


def whois_info(domain: str) -> dict:
    try:
        import whois  # pip install python-whois
    except ImportError:
        return {"whois_status": "Not attempted (python-whois not installed)"}
    try:
        w = whois.whois(domain)
        created = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        expiry = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
        age = (dt.datetime.now() - created.replace(tzinfo=None)).days if created else None
        org = str(w.get("org") or w.get("name") or "")
        return {
            "whois_status": "OK",
            "registrar": w.registrar,
            "created": str(created) if created else "",
            "expiry": str(expiry) if expiry else "",
            "domain_age_days": age,
            "abuse_email": next((e for e in (w.emails or []) if "abuse" in str(e).lower()), ""),
            "privacy_protected": any(k in org.lower() for k in ("privacy", "redacted", "proxy", "withheld")),
            "nameservers": ", ".join(sorted({str(n).lower() for n in (w.name_servers or [])})),
        }
    except Exception as e:
        return {"whois_status": f"Failed ({type(e).__name__})"}


def dns_info(domain: str) -> dict:
    out = {}
    try:
        out["ip"] = socket.gethostbyname(domain)
    except Exception:
        return {"dns_status": "DNS resolution failure"}
    try:
        import dns.resolver  # pip install dnspython
        out["mx"] = ", ".join(str(r.exchange).rstrip(".") for r in dns.resolver.resolve(domain, "MX"))
    except Exception:
        out["mx"] = ""
    out["dns_status"] = "OK"
    return out


def tls_info(domain: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=8) as s, ctx.wrap_socket(s, server_hostname=domain) as t:
            c = t.getpeercert()
        issuer = dict(x[0] for x in c.get("issuer", []))
        sans = sorted({v.lower() for k, v in c.get("subjectAltName", []) if k == "DNS"})
        return {"tls_status": "Valid", "cert_issuer": issuer.get("organizationName", "") or issuer.get("commonName", ""),
                "cert_valid_from": c.get("notBefore", ""), "cert_valid_to": c.get("notAfter", ""),
                "cert_serial": c.get("serialNumber", ""), "cert_san": sans[:50]}
    except ssl.SSLError as e:
        return {"tls_status": f"Invalid certificate ({e.reason})"}
    except Exception:
        return {"tls_status": "No HTTPS / unreachable"}


def capture(url: str, evidence_dir: str) -> dict:
    """Open the page in a headless browser, screenshot it, hash it with SHA-256."""
    rec = {"accessed_at": now_ist(), "requested_url": url}
    try:
        from playwright.sync_api import sync_playwright  # pip install playwright; playwright install chromium
    except ImportError:
        rec["capture_status"] = "Not attempted (playwright not installed)"
        return rec
    os.makedirs(evidence_dir, exist_ok=True)
    try:
        with sync_playwright() as p:
            b = p.chromium.launch()
            pg = b.new_page(java_script_enabled=True)
            resp = pg.goto(url, timeout=20000, wait_until="domcontentloaded")
            pg.wait_for_timeout(2500)
            name = hashlib.sha1(url.encode()).hexdigest()[:12] + ".png"
            path = os.path.join(evidence_dir, name)
            pg.screenshot(path=path, full_page=True)
            text = pg.inner_text("body")[:20000]
            html = pg.content()
            html_path = os.path.join(evidence_dir, name.replace(".png", ".html"))
            with open(html_path, "w", encoding="utf-8") as fh:
                fh.write(html)
            rec.update({
                "capture_status": "Captured",
                "final_url": pg.url,
                "http_status": resp.status if resp else "",
                "redirected": pg.url.rstrip("/") != url.rstrip("/"),
                "page_title": pg.title(),
                "screenshot": path,
                "screenshot_sha256": hashlib.sha256(open(path, "rb").read()).hexdigest(),
                "page_text": text[:5000],
                "html_file": html_path,
                "has_login_form": pg.locator("input[type=password]").count() > 0,
                "has_payment_words": any(k in text.lower() for k in ("upi", "pay now", "scan qr", "card number")),
            })
            from .pageintel import analyze_page, decode_qr
            rec.update(analyze_page(html, text, pg.url, decode_qr(path)))
            low = text.lower()
            if "captcha" in low or "verify you are human" in low:
                rec["capture_status"] = "CAPTCHA/bot protection"
            b.close()
    except Exception as e:
        msg = str(e).lower()
        rec["capture_status"] = ("Timeout" if "timeout" in msg else
                                 "DNS resolution failure" if "name_not_resolved" in msg else
                                 f"Page unavailable ({type(e).__name__})")
    return rec


def enrich_domain(domain: str, url: str | None, evidence_dir: str, offline: bool) -> dict:
    from . import geo
    if offline:
        rec = {"enrichment": "Skipped (offline demo mode)", "accessed_at": now_ist()}
        rec.update(geo.sample_for(domain))  # clearly labelled sample location
        return rec
    rec = {}
    rec.update(whois_info(domain))
    rec.update(dns_info(domain))
    rec.update(geo.lookup(rec.get("ip")))  # local DB-IP Lite lookup
    rec.update(tls_info(domain))
    rec.update(capture(url or f"http://{domain}", evidence_dir))
    return rec
