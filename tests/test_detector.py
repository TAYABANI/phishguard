"""Tests for the parser and rule-based checks. Run: python -m unittest -v"""

import unittest
from pathlib import Path

from detector import scan
from detector.heuristics import analyze, lookalike_brand
from detector.parser import parse_email

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def rules_for(raw: str):
    return {f.rule for f in analyze(parse_email(raw)).findings}


class LookalikeTests(unittest.TestCase):
    def test_catches_character_swaps_and_extra_words(self):
        self.assertEqual(lookalike_brand("paypa1.com"), "paypal")
        self.assertEqual(lookalike_brand("rnicrosoft.com"), "microsoft")
        self.assertEqual(lookalike_brand("paypal-secure-login.com"), "paypal")
        self.assertEqual(lookalike_brand("amazom.com"), "amazon")
        self.assertEqual(lookalike_brand("login.paypa1-security.com"), "paypal")

    def test_real_brand_domains_are_not_flagged(self):
        for domain in ("paypal.com", "mail.paypal.com", "microsoft.com", "login.microsoftonline.com", "amazon.co.uk"):
            self.assertIsNone(lookalike_brand(domain), domain)

    def test_ordinary_words_containing_a_brand_are_not_flagged(self):
        self.assertIsNone(lookalike_brand("pineapple.com"))
        self.assertIsNone(lookalike_brand("karachitechmeetup.org"))


class ParserTests(unittest.TestCase):
    def test_html_link_text_and_destination_are_both_kept(self):
        email = parse_email((SAMPLES / "paypal_credential_phish.eml").read_text(encoding="utf-8"))
        self.assertEqual(email.from_address, "service@paypa1-security.com")
        self.assertEqual(email.reply_to, "paypal.resolution.center@gmail.com")
        self.assertEqual(email.links[0].url, "http://185.23.44.10/paypal/login.php")
        self.assertEqual(email.links[0].text, "https://www.paypal.com/signin")

    def test_attachments_are_listed(self):
        email = parse_email((SAMPLES / "delivery_malware_attachment.eml").read_text(encoding="utf-8"))
        self.assertEqual(email.attachments, ["DHL_Shipping_Label.pdf.html"])

    def test_plain_pasted_text_without_headers(self):
        email = parse_email("Hi, please verify your account at http://bit.ly/abc123 immediately.")
        self.assertFalse(email.has_headers)
        self.assertEqual([l.url for l in email.links], ["http://bit.ly/abc123"])


class HeuristicTests(unittest.TestCase):
    def test_credential_phish_scores_high(self):
        result = analyze(parse_email((SAMPLES / "paypal_credential_phish.eml").read_text(encoding="utf-8")))
        self.assertEqual(result.level, "high")
        rules = {f.rule for f in result.findings}
        for expected in ("Reply-To mismatch", "Lookalike sender domain", "SPF failed", "DMARC failed",
                         "Link to raw IP address", "Link text does not match destination",
                         "Urgency or threats", "Asks for sensitive information"):
            self.assertIn(expected, rules)

    def test_malware_attachment_scores_high(self):
        result = analyze(parse_email((SAMPLES / "delivery_malware_attachment.eml").read_text(encoding="utf-8")))
        self.assertEqual(result.level, "high")
        detail = next(f.detail for f in result.findings if f.rule == "Dangerous attachment")
        self.assertIn("double extension", detail)

    def test_legitimate_newsletter_scores_low(self):
        result = analyze(parse_email((SAMPLES / "legit_event_newsletter.eml").read_text(encoding="utf-8")))
        self.assertEqual(result.level, "low", [f.rule for f in result.findings])
        self.assertEqual(result.score, 0)

    def test_punycode_and_at_sign_tricks(self):
        found = rules_for("Click http://xn--pypal-4ve.com/login or http://www.bank.com@evil.example/login")
        self.assertIn("Punycode domain", found)
        self.assertIn("'@' trick in URL", found)

    def test_score_is_capped_at_100(self):
        raw = (SAMPLES / "paypal_credential_phish.eml").read_text(encoding="utf-8")
        self.assertLessEqual(analyze(parse_email(raw)).score, 100)


class ScanWithoutAITests(unittest.TestCase):
    def test_verdicts_from_rules_only(self):
        expected = {
            "paypal_credential_phish.eml": "phishing",
            "delivery_malware_attachment.eml": "phishing",
            "legit_event_newsletter.eml": "legitimate",
        }
        for name, verdict in expected.items():
            report = scan((SAMPLES / name).read_text(encoding="utf-8"), use_ai=False)
            self.assertEqual(report.final_verdict, verdict, name)
            self.assertIsNone(report.ai)


if __name__ == "__main__":
    unittest.main()
