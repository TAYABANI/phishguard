"""Rule-based phishing indicators. Fast, free, explainable, and works offline."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .parser import ParsedEmail, domain_of

FREE_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
    "aol.com", "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
}
RISKY_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "work", "loan", "rest", "cam"}
DANGEROUS_EXT = {
    "exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "com", "pif", "msi", "jar", "ps1",
    "hta", "lnk", "iso", "img", "html", "htm", "svg", "docm", "xlsm", "pptm",
}
BRANDS = [
    "paypal", "microsoft", "office365", "outlook", "apple", "icloud", "amazon", "netflix",
    "google", "facebook", "instagram", "whatsapp", "dhl", "fedex", "linkedin", "binance",
    "coinbase", "meezan", "hbl", "jazzcash", "easypaisa", "daraz",
]
# Real brand-owned names that contain a brand word, so they are never flagged as lookalikes.
LEGIT_BRAND_DOMAINS = {"microsoftonline", "googleusercontent", "googlemail", "amazonaws", "appleid", "paypal-objects"}
URGENCY = [
    "urgent", "immediately", "within 24 hours", "within 48 hours", "account will be suspended",
    "account has been suspended", "account will be closed", "final notice", "action required",
    "unusual activity", "suspicious activity", "verify now", "act now", "limited time",
    "failure to", "last warning",
]
CREDENTIAL_ASK = [
    "verify your account", "confirm your password", "enter your password", "update your payment",
    "confirm your identity", "verify your identity", "login details", "card number", "cvv",
    "social security", "bank details", "one-time password", "otp", "reset your password",
    "confirm your billing", "update your billing",
]
GENERIC_GREETING = ["dear customer", "dear user", "dear client", "dear account holder", "dear valued"]


@dataclass
class Finding:
    rule: str
    detail: str
    points: int
    severity: str  # low | medium | high


@dataclass
class HeuristicResult:
    score: int
    level: str  # low | suspicious | high
    findings: list[Finding]


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _registered_name(domain: str) -> str:
    """'login.paypa1.com' -> 'paypa1' (good enough for lookalike checks)."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "edu"} and len(parts[-1]) == 2:
        return parts[-3]
    return parts[-2] if len(parts) >= 2 else parts[0]


def lookalike_brand(domain: str) -> str | None:
    """Return the brand a domain imitates, or None. Real brand domains are not flagged."""
    if not domain:
        return None
    name = _registered_name(domain)
    if name in BRANDS or name in LEGIT_BRAND_DOMAINS:
        return None  # the real brand, e.g. paypal.com or mail.paypal.com
    # Undo common character swaps: paypa1 -> paypal, m1crosoft -> microsoft, rnicrosoft -> microsoft.
    variants = {
        name.translate(str.maketrans("0135", "oles")).replace("rn", "m").replace("vv", "w"),
        name.translate(str.maketrans("0135", "oies")).replace("rn", "m").replace("vv", "w"),
    }
    for brand in BRANDS:
        if brand in variants:
            return brand
        if len(brand) >= 5 and _levenshtein(name, brand) == 1:
            return brand  # paypall, amazom
        pattern = rf"(^|[-_\d]){re.escape(brand)}($|[-_\d])"
        if len(brand) >= 4 and any(re.search(pattern, v) for v in variants | {name}):
            return brand  # paypal-secure-login, secure-amazon, paypa1-security
    return None


def _host(url: str) -> str:
    try:
        return (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _count_phrases(text: str, phrases: list[str]) -> list[str]:
    return [p for p in phrases if re.search(r"\b" + re.escape(p) + r"\b", text)]


def analyze(email: ParsedEmail) -> HeuristicResult:
    findings: list[Finding] = []

    def add(rule: str, detail: str, points: int, severity: str) -> None:
        findings.append(Finding(rule, detail, points, severity))

    text = f"{email.subject}\n{email.body_text}".lower()
    from_domain = email.from_domain

    # --- Sender checks -------------------------------------------------------
    if email.reply_to and email.reply_to_domain and from_domain and email.reply_to_domain != from_domain:
        add("Reply-To mismatch", f"Replies go to {email.reply_to_domain}, not the sender's domain {from_domain}.", 20, "high")

    if email.return_path and from_domain:
        rp = domain_of(email.return_path)
        if rp and rp != from_domain and not rp.endswith("." + from_domain):
            add("Return-Path mismatch", f"Bounce address domain {rp} differs from sender domain {from_domain}.", 5, "low")

    if from_domain in FREE_MAIL:
        name = email.from_name.lower()
        if any(b in name for b in BRANDS) or any(w in name for w in ("support", "security", "billing", "service", "team", "bank")):
            add("Brand name on free email", f'Display name "{email.from_name}" claims to be an organisation but uses {from_domain}.', 15, "medium")

    brand = lookalike_brand(from_domain)
    if brand:
        add("Lookalike sender domain", f"{from_domain} imitates {brand}.", 25, "high")

    auth = email.auth_results.lower()
    for check in ("spf", "dkim", "dmarc"):
        if re.search(rf"\b{check}=(fail|softfail|none)", auth):
            add(f"{check.upper()} failed", f"Authentication-Results shows {check.upper()} did not pass.", 15, "high")

    # --- Link checks ---------------------------------------------------------
    flagged_hosts: set[tuple[str, str]] = set()

    def flag_once(host: str, rule: str, detail: str, points: int, severity: str) -> None:
        if (host, rule) not in flagged_hosts:
            flagged_hosts.add((host, rule))
            add(rule, detail, points, severity)

    for link in email.links:
        host = _host(link.url)
        if not host:
            continue
        if _is_ip(host):
            flag_once(host, "Link to raw IP address", f"{link.url} points to an IP address instead of a domain.", 25, "high")
        if host in SHORTENERS:
            flag_once(host, "URL shortener", f"{link.url} hides its real destination.", 10, "medium")
        if host.rsplit(".", 1)[-1] in RISKY_TLDS:
            flag_once(host, "High-risk domain ending", f"{host} uses a top-level domain often abused for phishing.", 10, "medium")
        if "xn--" in host:
            flag_once(host, "Punycode domain", f"{host} may use look-alike characters from other alphabets.", 20, "high")
        if "@" in urlparse(link.url).netloc:
            flag_once(host, "'@' trick in URL", f"{link.url} uses '@' so the real host is hidden after it.", 15, "high")
        link_brand = lookalike_brand(host)
        if link_brand:
            flag_once(host, "Lookalike link domain", f"{host} imitates {link_brand}.", 25, "high")
        shown_host = _host(link.text) if re.match(r"^(https?://)?[\w.-]+\.[a-z]{2,}(/|$)", link.text.strip(), re.IGNORECASE) else ""
        if shown_host and shown_host != host and not host.endswith("." + shown_host):
            flag_once(host, "Link text does not match destination", f'Link shows "{link.text}" but really goes to {host}.', 25, "high")

    # --- Content checks ------------------------------------------------------
    urgent = _count_phrases(text, URGENCY)
    if urgent:
        add("Urgency or threats", "Pressure language: " + ", ".join(f'"{p}"' for p in urgent[:4]) + ".", min(20, 7 * len(urgent)), "medium")

    creds = _count_phrases(text, CREDENTIAL_ASK)
    if creds:
        add("Asks for sensitive information", "Requests: " + ", ".join(f'"{p}"' for p in creds[:4]) + ".", 15, "high")

    greet = _count_phrases(text, GENERIC_GREETING)
    if greet:
        add("Generic greeting", f'Uses "{greet[0]}" instead of your name.', 5, "low")

    # --- Attachment checks ---------------------------------------------------
    for name in email.attachments:
        parts = name.lower().rsplit(".", 2)
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in DANGEROUS_EXT:
            double = len(parts) == 3 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}
            detail = f'"{name}" is a risky file type' + (" disguised with a double extension." if double else ".")
            add("Dangerous attachment", detail, 35 if double else 30, "high")

    score = min(100, sum(f.points for f in findings))
    level = "high" if score >= 60 else "suspicious" if score >= 25 else "low"
    findings.sort(key=lambda f: -f.points)
    return HeuristicResult(score=score, level=level, findings=findings)
