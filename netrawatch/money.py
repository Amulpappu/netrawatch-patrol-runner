"""Money trail - read amounts lost from complaint text.

Indian formats: "Rs 45,000", "Rs.1,20,000", "₹2,50,000", "INR 6,00,000",
"Rs 2 lakh", "1.5 crore", "Rs 32k". Crypto amounts ("900 USDT") are kept
separately because they are not rupees.
"""
import re

RE_INR = re.compile(
    r"(?:rs\.?|inr|₹)\s*([0-9][0-9,]*(?:\.[0-9]+)?)\s*(lakhs?|lacs?|l\b|crores?|cr\b|k\b)?",
    re.I,
)
RE_CRYPTO = re.compile(r"([0-9][0-9,]*(?:\.[0-9]+)?)\s*(usdt|btc|eth|usdc)\b", re.I)
MULT = {"lakh": 1e5, "lakhs": 1e5, "lac": 1e5, "lacs": 1e5, "l": 1e5,
        "crore": 1e7, "crores": 1e7, "cr": 1e7, "k": 1e3}


def amounts_inr(text: str) -> list[int]:
    out = []
    for num, unit in RE_INR.findall(text or ""):
        try:
            v = float(num.replace(",", ""))
        except ValueError:
            continue
        v *= MULT.get((unit or "").lower(), 1)
        if v >= 1:
            out.append(int(v + 0.5))
    return out


def crypto_amounts(text: str) -> list[str]:
    return [f"{n} {c.upper()}" for n, c in RE_CRYPTO.findall(text or "")]


def money_fields(text: str) -> dict:
    a = amounts_inr(text)
    return {
        "amount_lost_inr": sum(a),            # total of rupee amounts mentioned
        "amounts_mentioned": a,
        "crypto_mentioned": crypto_amounts(text),
    }


def inr(n: int) -> str:
    """Indian digit grouping: 1250000 -> '₹12,50,000'."""
    s = str(int(n))
    if len(s) <= 3:
        return "₹" + s
    head, tail = s[:-3], s[-3:]
    parts = []
    while len(head) > 2:
        parts.insert(0, head[-2:])
        head = head[:-2]
    if head:
        parts.insert(0, head)
    return "₹" + ",".join(parts + [tail])
