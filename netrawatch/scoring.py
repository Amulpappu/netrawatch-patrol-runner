"""Step 4 - Red flags, weighted risk score, payment risk and website type.

Red-flag % = sum(weights of flags that fired) / sum(weights of flags we
could actually check) x 100.  Risk score = fired weight / `score_for_100`
(set by the Cyber Crime Wing), capped at 100; risk level comes from it. Flags we could not check (e.g. domain age with
no WHOIS) are left out of the denominator, so missing data never inflates or
deflates the score. Every flag carries a plain-English reason.
"""


FLAGGED_STATUSES = {"Previously Reported", "Blacklisted", "Under Monitoring", "Previously Actioned"}
NON_SCAM_TYPES = {"Benign/legitimate website", "Suspicious website – category undetermined"}


def _hit(text: str, words: list[str]) -> list[str]:
    t = text.lower()
    return [w for w in words if w in t]


def level_for(pct: float, levels: dict) -> str:
    lvl = "Low"
    for name, floor in sorted(levels.items(), key=lambda kv: kv[1]):
        if pct >= floor:
            lvl = name.capitalize()
    return lvl


def website_flags(
    rec: dict,
    text: str,
    cfg: dict,
    classification: tuple[str, float, str, str] | None = None,
) -> tuple[list[dict], list[str]]:
    """Return (fired flags, list of applicable flag keys)."""
    kw = cfg["keywords"]
    fired, applicable = [], []

    def check(key, condition, reason, can_check=True):
        if not can_check:
            return
        applicable.append(key)
        if condition:
            fired.append({"key": key, "label": cfg["website_flags"][key]["label"],
                          "weight": cfg["website_flags"][key]["weight"], "reason": reason})

    status = rec["intel_status"]
    check("blacklist_match", status == "Blacklisted", f"Local intel DB lists it as Blacklisted ({rec.get('intel_source','')})")
    check("previously_reported", status in ("Previously Reported", "Under Monitoring"), f"Intel DB status: {status}")
    check("previously_actioned", status == "Previously Actioned", "A blocking/takedown action was taken earlier")
    check("repeat_in_batch", rec["complaint_count"] > 1, f"Seen in {rec['complaint_count']} complaints in this batch")

    rel = rec.get("related", [])
    brand = [r for r in rel if r["kind"] == "Brand look-alike"]
    check("lookalike_brand", bool(brand), "Resembles protected brand: " + ", ".join(f"{r['of']} ({r['score']})" for r in brand))
    tld = [r for r in rel if r["kind"] in ("TLD variation", "Typo / look-alike")]
    check("tld_variation", bool(tld), "Variation of known domain: " + ", ".join(f"{r['of']} [{r['status']}]" for r in tld))

    flagged_sim = cfg.get("lookalike_flagged_similarity", 0.9)
    flagged_rel = [
        r for r in rel
        if r["kind"] in ("Typo / look-alike", "TLD variation")
        and r.get("score", 0) >= flagged_sim
        and r.get("status") in FLAGGED_STATUSES
    ]
    check(
        "lookalike_of_flagged",
        bool(flagged_rel),
        "; ".join(f"{r['score']} similar to {r['of']} [{r['status']}]" for r in flagged_rel),
    )

    shared_flagged = rec.get("shared_ip_flagged_with") or []
    check(
        "shared_ip_flagged",
        bool(shared_flagged),
        f"Shares IP {rec.get('ip', '')} with " + ", ".join(f"{d} [{st}]" for d, st in shared_flagged),
        can_check=bool(rec.get("ip")),
    )

    age = rec.get("domain_age_days")
    check("recently_registered", age is not None and age < cfg["domain_age_new_days"], f"Domain is {age} days old", can_check=age is not None)
    priv = rec.get("privacy_protected")
    check("privacy_whois", bool(priv), "WHOIS registrant hidden", can_check=priv is not None)
    tls = rec.get("tls_status")
    check("no_https", tls is not None and tls != "Valid", f"TLS: {tls}", can_check=tls is not None)

    sens = [f for f in rec.get("sensitive_fields", []) if f in ("otp", "cvv", "card", "pin", "aadhaar", "password", "pan")]
    check("sensitive_form", bool(sens), "Page form fields ask for: " + ", ".join(sens), can_check="sensitive_fields" in rec)
    final = (rec.get("final_url") or "").lower()
    moved = bool(final) and rec.get("domain", "") not in final
    check("redirect_other_domain", moved, f"Redirected to {final}", can_check=bool(final))

    for key in (
        "unrealistic_returns",
        "urgent_payment",
        "fake_authority",
        "credential_request",
        "fake_job_or_task",
        "threat_extortion",
        "non_delivery_or_blocked",
    ):
        words = _hit(text, kw[key])
        check(key, bool(words), "Text mentions: " + ", ".join(f'"{w}"' for w in words[:4]))

    ai_cfg = cfg["website_flags"].get("ai_scam_category")
    if ai_cfg:
        ftype, conf, why, _ = classification if classification is not None else classify(text, cfg, rec)
        applicable.append("ai_scam_category")
        # Keyword-derived confidence partly double-counts keyword flags, so keep the weight small.
        if ftype not in NON_SCAM_TYPES and conf >= ai_cfg["moderate"]:
            ai_w = ai_cfg["weight_high"] if conf >= ai_cfg["high"] else ai_cfg["weight_moderate"]
            if ai_w > 0:
                why_text = why[0].lower() + why[1:] if why else ""
                fired.append({
                    "key": "ai_scam_category",
                    "label": ai_cfg["label"],
                    "weight": ai_w,
                    "reason": f"Classified as {ftype} at {int(round(conf * 100))}% ({why_text})",
                })
    return fired, applicable


def payment_flags(rec: dict, text: str, payment_ids: list[dict], cfg: dict, website_type: str = "") -> list[dict]:
    kw, pf = cfg["keywords"], cfg["payment_flags"]
    out = []

    def add(key, reason):
        out.append({"key": key, "label": pf[key]["label"], "weight": pf[key]["weight"], "reason": reason})

    upis = [p["value"] for p in payment_ids if p["type"] == "UPI ID"]
    accts = [p["value"] for p in payment_ids if p["type"] == "Bank Account"]
    biz_words = _hit(text, kw.get("business_claim", []))
    is_commercial_type = website_type in set(cfg.get("commercial_categories", []))
    if upis and website_type != "Benign/legitimate website" and (biz_words or is_commercial_type):
        if is_commercial_type:
            reason = f"{website_type} but payment to personal UPI {upis[0]}"
        else:
            reason = f"Business claim ({', '.join(biz_words[:3])}) but payment to personal UPI {upis[0]}"
        add("personal_upi_commercial", reason)
    if len(set(upis)) > 1:
        add("multiple_upi", f"{len(set(upis))} different UPI IDs: " + ", ".join(sorted(set(upis))))
    c = _hit(text, kw["crypto_payment"]) or [p["value"][:10] + "…" for p in payment_ids if p["type"] == "Crypto Wallet"]
    if c:
        add("crypto_payment", "Mentions: " + ", ".join(c[:3]))
    g = _hit(text, kw["gift_card_payment"])
    if g:
        add("gift_card_payment", "Mentions: " + ", ".join(g[:3]))
    if accts:
        add("bank_transfer_individual", f"Transfer asked to account {accts[0]}")
    if "payment link" in text.lower() or "pay link" in text.lower():
        add("payment_link_unknown", "Victim was sent a payment link")
    if "qr" in text.lower() and not upis and not rec.get("upi_qr"):
        add("qr_unidentified", "QR code used but beneficiary not visible in complaint")

    # ---- evidence from the captured web page (live mode) ----
    page_upi = rec.get("upi_ids_page", [])
    have = {f["key"] for f in out}
    if len(set(page_upi) | set(upis)) > 1 and "multiple_upi" not in have:
        add("multiple_upi", "Different UPI IDs on page/complaint: " + ", ".join(sorted(set(page_upi) | set(upis))))
    if rec.get("crypto_page") and "crypto_payment" not in have:
        add("crypto_payment", "Wallet address shown on page: " + rec["crypto_page"][0][:14] + "…")
    if rec.get("gift_card_request") and "gift_card_payment" not in have:
        add("gift_card_payment", "Page asks for gift card / voucher codes")
    if rec.get("bank_accounts_page") and "bank_transfer_individual" not in have:
        add("bank_transfer_individual", "Bank account shown on page: " + rec["bank_accounts_page"][0])
    if rec.get("payment_links_external") and "payment_link_unknown" not in have:
        add("payment_link_unknown", "Payment link to another domain: " + rec["payment_links_external"][0][:80])
    if rec.get("qr_codes_found") and not rec.get("upi_qr"):
        add("qr_unidentified", f"{rec['qr_codes_found']} QR code(s) on page without a decodable UPI beneficiary")
    if rec.get("payment_mismatch"):
        add("gateway_domain_mismatch", rec["payment_mismatch"][0])
    collects = bool(page_upi or rec.get("bank_accounts_page") or rec.get("crypto_page") or rec.get("upi_qr"))
    if collects and not rec.get("payment_gateways"):
        add("no_recognised_gateway", "Takes money by " + ", ".join(m for m in rec.get("payment_modes_page", []) if m != "Payment gateway") + " with no recognised gateway")
    if (page_upi or rec.get("bank_accounts_page")) and not rec.get("payment_gateways"):
        add("payment_in_image_or_text", "UPI / bank details written on the page instead of a checkout")
    return out


def payment_modes(text: str, payment_ids: list[dict], rec: dict | None = None) -> list[str]:
    t = text.lower()
    modes = list((rec or {}).get("payment_modes_page", []))
    if any(p["type"] == "UPI ID" for p in payment_ids) or "upi" in t or "gpay" in t or "phonepe" in t:
        modes.append("UPI")
    if "qr" in t:
        modes.append("UPI QR")
    if any(p["type"] in ("Bank Account", "IFSC") for p in payment_ids) or any(w in t for w in ("imps", "neft", "rtgs")):
        modes.append("Bank Transfer")
    if any(w in t for w in ("card", "cvv")):
        modes.append("Card")
    if any(w in t for w in ("usdt", "bitcoin", "crypto", "btc")) or any(p["type"] == "Crypto Wallet" for p in payment_ids):
        modes.append("Crypto")
    if "gift card" in t or "voucher" in t:
        modes.append("Gift card")
    return list(dict.fromkeys(modes)) or ["Not identified"]


def payment_summary(rec: dict, p_fired: list[dict]) -> dict:
    """Section (h) output fields."""
    keys = {f["key"] for f in p_fired}
    gws = rec.get("payment_gateways", [])
    collects = bool(rec.get("upi_ids_page") or rec.get("bank_accounts_page") or rec.get("crypto_page") or rec.get("upi_qr"))
    page_seen = "payment_modes_page" in rec
    return {
        "payment_gateway": ", ".join(gws) if gws else ("Not identified" if page_seen else "Not checked (page not captured)"),
        "payment_gateway_domain": ", ".join(rec.get("payment_gateway_domains", [])),
        "beneficiary_visible": "Visible" if rec.get("beneficiary_visible") else ("Not visible" if page_seen else "Not checked"),
        "beneficiary_names": rec.get("beneficiary_names", []),
        "anonymous_payment": "Yes" if keys & {"crypto_payment", "gift_card_payment"} else "No",
        "suspicious_payment": "Yes" if p_fired else "No",
        "illegal_gateway_indicator": ("Requires Verification" if (collects and not gws) or "gateway_domain_mismatch" in keys
                                      else "No" if page_seen else "Not checked"),
        "payment_red_flag_count": len(p_fired),
    }


def classify(text: str, cfg: dict, rec: dict | None = None, use_llm: bool = False) -> tuple[str, float, str, str]:
    """Website/fraud type. Local LLM when enabled and running, else keywords.
    Returns (type, confidence 0-1, reason, source)."""
    rec = rec or {}
    if rec.get("intel_status") == "Whitelisted or Benign":
        return "Benign/legitimate website", 0.9, "Domain is on the whitelist", "intel DB"
    if use_llm:
        from .llm import classify_llm
        r = classify_llm(text, list(cfg["fraud_types"].keys()))
        if r:
            return (*r, "local LLM")
    t = text.lower()
    best, best_hits = "Suspicious website – category undetermined", []
    for ftype, words in cfg["fraud_types"].items():
        hits = list(dict.fromkeys(w for w in words if w in t))
        if len(hits) > len(best_hits):
            best, best_hits = ftype, hits
    if not best_hits:
        return "Suspicious website – category undetermined", 0.3, "No strong keywords", "keywords"
    cls_cfg = cfg.get("classifier", {})
    by_hits = {int(k): float(v) for k, v in cls_cfg.get("confidence_by_hits", {1: 0.5, 2: 0.65, 3: 0.8, 4: 0.95}).items()}
    min_conf = float(cls_cfg.get("min_confidence", 0.6))
    hit_count = len(best_hits)
    max_key = max(by_hits)
    conf = round(by_hits.get(hit_count, by_hits[max_key] if hit_count >= max_key else 0.3), 2)
    if conf < min_conf:
        kw_label = "keyword" if hit_count == 1 else "keywords"
        reason = f"Possible: {best} ({hit_count} {kw_label}: {', '.join(best_hits)}) – not enough evidence"
        return "Suspicious website – category undetermined", conf, reason, "keywords"
    return best, conf, "Keywords: " + ", ".join(best_hits), "keywords"


def score(rec: dict, text: str, payment_ids: list[dict], cfg: dict, use_llm: bool = False) -> dict:
    classification = classify(text, cfg, rec, use_llm)
    ftype, conf, why, src = classification
    w_fired, applicable = website_flags(rec, text, cfg, classification=classification)
    p_fired = payment_flags(rec, text, payment_ids, cfg, website_type=ftype)
    w_total = sum(
        cfg["website_flags"][k].get("weight", cfg["website_flags"][k].get("weight_high", 0))
        for k in applicable
    )
    p_total = sum(v["weight"] for v in cfg["payment_flags"].values())
    w_score = sum(f["weight"] for f in w_fired)
    p_score = sum(f["weight"] for f in p_fired)
    all_weight = w_total + p_total
    pts = w_score + p_score
    pct = int(100 * pts / all_weight + 0.5) if all_weight else 0            # share of applicable weight
    risk = int(min(100.0, 100 * pts / cfg["score_for_100"]) + 0.5)          # configurable risk score
    p_pct = int(min(100.0, 100 * p_score / cfg["score_for_100"] * 2) + 0.5)  # payment-only score
    lvl = level_for(risk, cfg["risk_levels"])
    action = {"Critical": "Verify → Notice/Block", "High": "Verify → Notice", "Medium": "Verify / Monitor", "Low": "Monitor"}[lvl]
    return {
        "website_flags": w_fired, "payment_flags": p_fired,
        "applicable_criteria": len(applicable) + len(cfg["payment_flags"]),
        "weighted_score": pts, "red_flag_pct": pct,
        "risk_score": risk, "risk_level": lvl,
        "payment_risk_pct": p_pct, "payment_modes": payment_modes(text, payment_ids, rec),
        "website_type": ftype, "ai_confidence": conf, "type_reason": why, "type_source": src, "action": action,
        **payment_summary(rec, p_fired),
    }
