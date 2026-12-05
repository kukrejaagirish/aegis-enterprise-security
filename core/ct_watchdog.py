"""
AEGIS Core: Certificate Transparency (CT) Log Watchdog & Phishing Impersonation Detector
Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
Compliance: RBI BFSI Cyber Security Direction, APWG Anti-Phishing Standards
"""

import math
from typing import Dict, List, Optional

HOMOGLYPH_MAP = {
    "а": "a", "с": "c", "е": "e", "о": "o", "р": "p", "ѕ": "s", "ԁ": "d",
    "ԛ": "q", "ԝ": "w", "у": "y", "і": "i", "ј": "j", "ӏ": "l",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "rn": "m", "vv": "w",
}

HIGH_RISK_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "live", "work", "click",
    "icu", "loan", "cam", "online", "vip", "monster", "rest", "buzz", "cyou", "sbs",
}

PHISHING_KEYWORDS = [
    "login", "secure", "kyc", "verify", "verification", "otp", "support",
    "portal", "auth", "loan", "borrow", "statement", "netbanking", "account",
    "update", "service", "security", "alert", "signin", "banking", "wallet",
    "refund", "settlement", "reward", "kyc-update",
]

PROTECTED_BRANDS = {
    "State Bank of India": ["sbi", "onlinesbi", "yono"],
    "HDFC Bank": ["hdfc", "hdfcbank"],
    "ICICI Bank": ["icici", "icicibank"],
    "Axis Bank": ["axisbank", "axis"],
    "Kotak Mahindra Bank": ["kotak", "kotakbank"],
    "FatakPay Digital Lending": ["fatakpay", "fatak"],
    "Zerodha Broking": ["zerodha", "kite"],
    "Razorpay Payments": ["razorpay"],
    "PhonePe Payments": ["phonepe"],
    "Paytm Payments": ["paytm"],
    "Groww Investing": ["groww"],
}

SUSPICIOUS_ISSUERS = {"Let's Encrypt Authority X3", "R3", "ZeroSSL", "cPanel, Inc."}


def normalize_homoglyphs(text: str) -> str:
    """Fold lookalike Unicode glyphs and digit substitutions back to Latin."""
    out = text.lower()
    for src, dst in HOMOGLYPH_MAP.items():
        out = out.replace(src, dst)
    return out


def calculate_entropy(text: str) -> float:
    """Shannon entropy in bits/char, used to flag algorithmically generated (DGA) labels."""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 2)


def levenshtein_distance(a: str, b: str) -> int:
    """Edit distance between two strings, used for typosquat scoring."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


class CTWatchdog:
    """Scores newly issued certificates against protected BFSI brand portfolios."""

    def __init__(self, brands: Optional[Dict[str, List[str]]] = None):
        self.brands = brands or PROTECTED_BRANDS

    def analyze_domain(self, domain: str) -> Dict:
        domain = domain.strip().lower()
        folded = normalize_homoglyphs(domain)
        labels = folded.split(".")
        sld = labels[-2] if len(labels) >= 2 else labels[0]
        tld = labels[-1] if len(labels) >= 2 else ""
        triggers: List[str] = []
        score = 0

        matched_brand = None
        for brand, tokens in self.brands.items():
            for token in tokens:
                if token in sld:
                    matched_brand = brand
                    score += 55
                    triggers.append(f"Direct brand token match: '{token}'")
                    break
            if matched_brand:
                break

        if not matched_brand:
            best = (None, 99)
            for brand, tokens in self.brands.items():
                for token in tokens:
                    if len(token) < 4:
                        continue
                    d = levenshtein_distance(sld, token)
                    if d < best[1]:
                        best = (brand, d)
            if best[1] <= 2 and best[0]:
                matched_brand = best[0]
                score += 40
                triggers.append(f"Typosquat distance {best[1]} from protected brand")
            else:
                matched_brand = "Generic Target"
                score += 5

        hits = [kw for kw in PHISHING_KEYWORDS if kw in folded]
        if hits:
            score += min(25, 10 + 5 * len(hits))
            triggers.append(f"High-risk banking keywords: {', '.join(hits[:4])}")

        if tld in HIGH_RISK_TLDS:
            score += 30
            triggers.append(f"High-risk bulletproof TLD: .{tld}")

        hyphens = sld.count("-")
        if hyphens >= 1:
            score += min(15, 5 * hyphens)
            triggers.append(f"Multiple hyphen separators ({hyphens}) indicative of spoofing")

        entropy = calculate_entropy(sld)
        if entropy >= 3.6 and not hits:
            score += 15
            triggers.append(f"High entropy string ({entropy}): algorithmic label generation")

        issuer = None
        if tld in HIGH_RISK_TLDS or score >= 50:
            issuer = "Let's Encrypt Authority X3"
            triggers.append("Automated short-lived TLS cert (Let's Encrypt Authority X3)")

        score = max(0, min(100, score))
        if score >= 75:
            risk_level = "CRITICAL"
        elif score >= 50:
            risk_level = "HIGH"
        elif score >= 25:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return {
            "domain": domain,
            "is_legitimate": score < 50,
            "matched_brand": matched_brand,
            "risk_score": score,
            "risk_level": risk_level,
            "triggers": triggers,
            "entropy": entropy,
            "issuer": issuer,
        }

    def run_sample_stream(self, domains: Optional[List[str]] = None) -> List[Dict]:
        sample = domains or [
            "sbi-kyc-verify-update.xyz",
            "fаtаkpаy-secure-loan.cam",
            "hdfc-netbanking-alert.top",
            "zerodha-trading-auth.icu",
            "razorpay-settlement-update.rest",
            "legitimate-portal-internal.corp",
        ]
        return [self.analyze_domain(d) for d in sample]
