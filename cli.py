"""Command-line scanner.

Usage:
    python cli.py samples/paypal_credential_phish.eml
    python cli.py email.eml --no-ai
    python cli.py email.eml --json
    python cli.py samples/sms/bisp_prize_fee.txt --sms   (first line "From: <sender>", then the message)
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from detector import scan, scan_message

COLORS = {"phishing": "\033[91m", "suspicious": "\033[93m", "legitimate": "\033[92m"}
RESET = "\033[0m"


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan an email for phishing.")
    parser.add_argument("file", type=Path, help="Path to a .eml or .txt email file")
    parser.add_argument("--no-ai", action="store_true", help="Rule-based scan only (no Claude API call)")
    parser.add_argument("--sms", action="store_true", help="File is an SMS / WhatsApp message, not an email")
    parser.add_argument("--json", action="store_true", help="Print the full report as JSON")
    args = parser.parse_args()

    raw = args.file.read_text(encoding="utf-8", errors="replace")
    if args.sms:
        first, _, text = raw.partition("\n")
        sender = first.removeprefix("From:").strip() if first.startswith("From:") else ""
        report = scan_message(sender, text if sender else raw, use_ai=not args.no_ai)
    else:
        report = scan(raw, use_ai=not args.no_ai)

    if args.json:
        print(json.dumps(asdict(report), indent=2))
        return 0

    color = COLORS.get(report.final_verdict, "")
    print(f"\n{color}VERDICT: {report.final_verdict.upper()}  (risk {report.final_score}/100){RESET}")
    if report.kind == "message":
        print(f"From: {report.message.sender or 'unknown'}\n")
    else:
        print(f"From: {report.email.from_name} <{report.email.from_address}>   Subject: {report.email.subject}\n")

    print(f"Rule-based scan: {report.rules.score}/100 ({report.rules.level})")
    for f in report.rules.findings:
        print(f"  [{f.severity:6}] {f.rule}: {f.detail}")

    if report.ai is None:
        print("\nAI analysis: skipped (--no-ai)")
    elif not report.ai.available:
        print(f"\nAI analysis: unavailable - {report.ai.error}")
    else:
        ai = report.ai
        print(f"\nClaude: {ai.verdict} ({ai.confidence}% confident), attack type: {ai.attack_type}")
        print(f"  {ai.summary}")
        for flag in ai.red_flags:
            print(f"  [{flag['severity']:6}] {flag['indicator']}: {flag['evidence']}")
        if ai.recommended_actions:
            print("\nWhat to do:")
            for action in ai.recommended_actions:
                print(f"  - {action}")
    return 1 if report.final_verdict == "phishing" else 0


if __name__ == "__main__":
    sys.exit(main())
