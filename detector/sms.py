"""Rule-based detection of bank and mobile-wallet scam messages (SMS / WhatsApp) common in Pakistan.

Works on English messages. Each rule adds risk points, like the email checks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .heuristics import SHORTENERS, RISKY_TLDS, Finding, HeuristicResult, lookalike_brand

# Organisations scammers pretend to be, with the domains they really own.
ORGS = {
    "HBL": (["hbl", "habib bank"], ["hbl.com", "hblibank.com.pk"]),
    "UBL": (["ubl", "united bank"], ["ubldigital.com", "ubl.com.pk"]),
    "MCB": (["mcb", "muslim commercial"], ["mcb.com.pk"]),
    "Meezan Bank": (["meezan"], ["meezanbank.com"]),
    "Bank Alfalah": (["alfalah"], ["bankalfalah.com"]),
    "Allied Bank": (["allied bank", "abl"], ["abl.com"]),
    "JazzCash": (["jazzcash", "jazz cash"], ["jazzcash.com.pk"]),
    "Easypaisa": (["easypaisa", "easy paisa"], ["easypaisa.com.pk"]),
    "State Bank of Pakistan": (["state bank", "sbp"], ["sbp.org.pk"]),
    "BISP / Ehsaas": (["bisp", "benazir income", "benazir kafalat", "ehsaas"], ["bisp.gov.pk"]),
    "NADRA": (["nadra"], ["nadra.gov.pk"]),
    "FIA": (["fia", "federal investigation"], ["fia.gov.pk"]),
    "PTA": (["pta", "telecom authority"], ["pta.gov.pk"]),
}
OFFICIAL_DOMAINS = {d for _, domains in ORGS.values() for d in domains}

# Phrase groups (English).
OTP_ASK = [
    r"\b(send|share|tell|give|provide|forward|reply with)\b.{0,30}\b(otp|pin|code|password|cvv)\b",
    r"\b(otp|pin|code|password)\b.{0,30}\b(to|with)\b.{0,15}\b(us|our agent|this number|our representative)\b",
]
SAFETY_NOTICE = [
    r"\b(never|do not|don't|dont)\b.{0,25}\b(share|disclose|tell)\b",
    r"\bnever\b.{0,25}\b(ask|asks)\b.{0,25}\b(otp|pin|password)\b",
]
ACCOUNT_THREAT = [
    r"\b(account|acc|a/c|card|atm card|sim|wallet)\b.{0,30}\b(block|blocked|suspend\w*|close\w*|deactivat\w*)\b",
    r"\b(biometric|re-?verification|verify your account|kyc)\b",
]
PRIZE = [
    r"\b(congratulations)\b",
    r"\b(you have won|you won|lucky draw|prize|reward|winner)\b",
    r"\b(rs\.?|pkr)\s?\d[\d,]*\b.{0,40}\b(approved for you|for you|in your name)\b",
]
FEE_ASK = [
    r"\b(fee|charges|tax|processing|advance|registration)\b.{0,30}\b(pay|send|transfer|deposit)\w*",
    r"\b(pay|send|transfer|deposit)\w*\b.{0,30}\b(fee|charges|tax)\b",
    r"\b(send|transfer)\b.{0,30}\b(rs\.?|pkr|rupees|amount|balance|load)\b",
    r"\b(easyload|send balance|mobile load)\b",
]
CALL_BACK = [
    r"\b(call|contact|whatsapp)\b.{0,30}(\+92|0)3\d{2}[-\s]?\d{7}",
]
APP_INSTALL = [
    r"\.apk\b",
    r"\b(download|install)\b.{0,25}\b(app|application|apk)\b",
    r"\b(anydesk|teamviewer|quicksupport|rustdesk)\b",
]
URGENCY = [
    r"\b(urgent|urgently|immediately|right now|today only|final warning|last chance)\b",
    r"\b(24|48|12)\s?(hours|hrs)\b",
]
OFFICIAL_SENDER = re.compile(r"^(\d{3,6}|[A-Za-z][A-Za-z0-9 .\-]{1,15})$")  # short codes / sender IDs like 8889, "HBL"
MOBILE_NUMBER = re.compile(r"^(\+?92|0)?3\d{2}[-\s]?\d{7}$")
URL_RE = re.compile(r"(https?://[^\s]+|www\.[^\s]+|\b[\w-]+\.(?:com|pk|net|org|info|xyz|top|online|site|live|click|link)(?:/[^\s]*)?)", re.IGNORECASE)


@dataclass
class Message:
    sender: str
    text: str


def _matches(patterns: list[str], text: str) -> list[str]:
    found = []
    for pattern in patterns:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            found.append(m.group(0).strip())
    return found


def _claimed_orgs(text: str) -> list[str]:
    lowered = text.lower()
    return [name for name, (keywords, _) in ORGS.items()
            if any(re.search(rf"(^|[^\w]){re.escape(k)}($|[^\w])", lowered) for k in keywords)]


def _host(url: str) -> str:
    url = url if "://" in url else "http://" + url
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_official(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in OFFICIAL_DOMAINS)


def analyze_message(msg: Message) -> HeuristicResult:
    findings: list[Finding] = []

    def add(rule: str, detail: str, points: int, severity: str) -> None:
        findings.append(Finding(rule, detail, points, severity))

    text = " ".join(msg.text.split())
    sender = msg.sender.strip()
    orgs = _claimed_orgs(text)
    safety_notice = _matches(SAFETY_NOTICE, text)

    # --- Who sent it ---------------------------------------------------------
    if orgs and sender and MOBILE_NUMBER.match(sender.replace(" ", "")):
        add("Organisation using a personal number",
            f"Claims to be {', '.join(orgs)} but was sent from a normal mobile number ({sender}). Banks and wallets use official short codes or verified business accounts.",
            25, "high")

    # --- What it asks for ----------------------------------------------------
    otp = _matches(OTP_ASK, text)
    if otp and not safety_notice:
        add("Asks for OTP, PIN or password", f'"{otp[0]}". No bank, wallet or government office ever asks for these.', 35, "high")
    elif safety_notice:
        add("Safety reminder present", f'Contains a warning such as "{safety_notice[0]}". Real banks include this. (No points.)', 0, "low")

    fee = _matches(FEE_ASK, text)
    if fee:
        add("Asks you to pay or send money", f'"{fee[0]}". Real prizes and government payments never need a fee.', 25, "high")

    app = _matches(APP_INSTALL, text)
    if app:
        add("Asks you to install an app", f'"{app[0]}". Fake banking apps and screen-sharing apps are used to empty accounts.', 30, "high")

    callback = _matches(CALL_BACK, text)
    if callback:
        add("Tells you to call or WhatsApp a mobile number", f'"{callback[0]}". Official helplines are UAN or toll-free numbers, not personal mobiles.', 15, "medium")

    # --- How it pressures you ------------------------------------------------
    threat = _matches(ACCOUNT_THREAT, text)
    if threat:
        add("Account or card block threat", f'"{threat[0]}". Scammers scare you into acting fast.', 15, "medium")

    prize = _matches(PRIZE, text)
    if prize:
        points = 20 if (fee or otp or orgs) else 10
        add("Prize, reward or free money", f'"{prize[0]}". Unexpected winnings are the most common scam opening.', points, "medium")

    urgent = _matches(URGENCY, text)
    if urgent:
        add("Urgency", "Pressure words: " + ", ".join(f'"{u}"' for u in urgent[:3]) + ".", min(15, 5 * len(urgent)), "low")

    # --- Links ---------------------------------------------------------------
    for url in dict.fromkeys(m if isinstance(m, str) else m[0] for m in URL_RE.findall(text)):
        host = _host(url.rstrip(".,;:!)"))
        if not host or _is_official(host):
            continue
        if host in SHORTENERS:
            add("Shortened link", f"{url} hides where it really goes.", 15, "medium")
        elif host.rsplit(".", 1)[-1] in RISKY_TLDS:
            add("High-risk link", f"{host} uses a domain ending often used by scammers.", 15, "medium")
        brand = lookalike_brand(host)
        claimed_bank_in_domain = next((name for name, (keywords, _) in ORGS.items()
                                       if any(len(k) >= 3 and k.replace(" ", "") in host for k in keywords)), None)
        if brand or claimed_bank_in_domain:
            add("Fake bank or wallet website", f"{host} looks like {brand or claimed_bank_in_domain} but is not their official site.", 30, "high")
        elif orgs:
            add("Link is not an official website", f"Message claims to be {orgs[0]} but links to {host}.", 20, "high")

    score = min(100, sum(f.points for f in findings))
    level = "high" if score >= 60 else "suspicious" if score >= 25 else "low"
    findings.sort(key=lambda f: -f.points)
    return HeuristicResult(score=score, level=level, findings=findings)
