"""PhishGuard: AI-assisted detector for phishing emails and bank / wallet scam messages."""

from __future__ import annotations

from dataclasses import dataclass

from .ai import AIResult, analyze_message_with_claude, analyze_with_claude
from .heuristics import HeuristicResult, analyze as analyze_rules
from .parser import ParsedEmail, parse_email
from .sms import Message, analyze_message

__all__ = ["Report", "MessageReport", "scan", "scan_message", "parse_email", "analyze_rules", "analyze_message", "analyze_with_claude"]

AI_RISK = {"phishing": 90, "suspicious": 55, "legitimate": 10}


@dataclass
class Report:
    email: ParsedEmail
    rules: HeuristicResult
    ai: AIResult | None
    final_verdict: str  # phishing | suspicious | legitimate
    final_score: int
    kind: str = "email"


@dataclass
class MessageReport:
    message: Message
    rules: HeuristicResult
    ai: AIResult | None
    final_verdict: str
    final_score: int
    kind: str = "message"


def _combine(rules: HeuristicResult, ai: AIResult | None) -> tuple[str, int]:
    if ai and ai.available:
        # Blend: Claude reads context the rules can't, the rules catch technical tricks Claude may miss.
        score = round(0.6 * AI_RISK[ai.verdict] + 0.4 * rules.score)
        verdict = ai.verdict
        if rules.score >= 60 and verdict == "legitimate":
            verdict = "suspicious"  # strong technical red flags override a clean AI read
        return verdict, score
    return {"high": "phishing", "suspicious": "suspicious", "low": "legitimate"}[rules.level], rules.score


def scan_message(sender: str, text: str, use_ai: bool = True) -> MessageReport:
    """Check an SMS / WhatsApp message for bank and mobile-wallet scams."""
    msg = Message(sender=sender.strip(), text=text.strip())
    rules = analyze_message(msg)
    ai = analyze_message_with_claude(msg.sender, msg.text, rules) if use_ai else None
    verdict, score = _combine(rules, ai)
    return MessageReport(message=msg, rules=rules, ai=ai, final_verdict=verdict, final_score=score)


def scan(raw_email: str, use_ai: bool = True) -> Report:
    """Run the rule-based scan and (optionally) Claude, then combine them into one verdict."""
    parsed = parse_email(raw_email)
    rules = analyze_rules(parsed)
    ai = analyze_with_claude(raw_email, parsed, rules) if use_ai else None

    verdict, score = _combine(rules, ai)
    return Report(email=parsed, rules=rules, ai=ai, final_verdict=verdict, final_score=score)
