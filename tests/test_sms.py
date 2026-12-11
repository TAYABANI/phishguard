"""Tests for the bank / mobile-wallet scam message checks (no API calls)."""

import unittest
from pathlib import Path

from detector import scan_message
from detector.sms import Message, analyze_message

SMS_DIR = Path(__file__).resolve().parent.parent / "samples" / "sms"


def load(name: str) -> tuple[str, str]:
    first, _, text = (SMS_DIR / name).read_text(encoding="utf-8").partition("\n")
    return first.removeprefix("From:").strip(), text.strip()


def rules_for(sender: str, text: str) -> set[str]:
    return {f.rule for f in analyze_message(Message(sender, text)).findings}


class SampleMessages(unittest.TestCase):
    def test_scam_samples_flagged_as_phishing(self):
        for name in ["hbl_otp_account_block.txt", "bisp_prize_fee.txt", "jazzcash_fake_app.txt"]:
            with self.subTest(name=name):
                report = scan_message(*load(name), use_ai=False)
                self.assertEqual(report.final_verdict, "phishing")

    def test_real_bank_alert_is_legitimate(self):
        report = scan_message(*load("legit_hbl_transaction_alert.txt"), use_ai=False)
        self.assertEqual(report.final_verdict, "legitimate")
        self.assertEqual(report.final_score, 0)


class Rules(unittest.TestCase):
    def test_otp_request(self):
        self.assertIn("Asks for OTP, PIN or password", rules_for("", "Send your OTP code now or your account will be blocked"))

    def test_never_share_notice_is_not_an_otp_request(self):
        self.assertNotIn("Asks for OTP, PIN or password",
                         rules_for("UBL", "Your OTP is 4821. Never share your OTP or PIN with anyone."))

    def test_bank_name_from_mobile_number(self):
        self.assertIn("Organisation using a personal number", rules_for("0300-1234567", "Meezan Bank: your card has been blocked"))

    def test_bank_short_code_is_fine(self):
        self.assertNotIn("Organisation using a personal number", rules_for("8079", "Meezan Bank: PKR 2,000 credited"))

    def test_fake_bank_domain(self):
        self.assertIn("Fake bank or wallet website", rules_for("", "Verify now: https://easypaisa-verify.site/login"))

    def test_official_domain_not_flagged(self):
        found = rules_for("HBL", "Download the HBL Mobile app from https://www.hbl.com/mobile")
        self.assertNotIn("Fake bank or wallet website", found)
        self.assertNotIn("Link is not an official website", found)

    def test_apk_link(self):
        self.assertIn("Asks you to install an app", rules_for("", "Install now: http://bit.ly/x/update.apk"))

    def test_normal_personal_message(self):
        self.assertEqual(analyze_message(Message("03001234567", "Hey, see you tomorrow at 5")).score, 0)


if __name__ == "__main__":
    unittest.main()
