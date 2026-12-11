# PhishGuard: AI-Assisted Phishing Email & Bank Scam Detector

PhishGuard checks a suspicious **email** or **SMS / WhatsApp message** and tells you whether it is **phishing**, **suspicious** or **legitimate**, and explains why in plain language.

It includes a **bank and mobile-wallet scam detector built for Pakistan**: it catches the fake HBL, Meezan, JazzCash, Easypaisa, BISP and FIA messages that are used to steal OTPs and money.

It combines two layers, the way a SOC analyst triages a reported email:

1. **Rule-based checks**: fast, free, offline technical checks for sender spoofing, lookalike domains, malicious links and dangerous attachments.
2. **AI analysis with Claude**: reads the email in context, spots social-engineering tactics the rules can't, and writes an analyst-style verdict with evidence and next steps.

Built by **Ahsan Tayabani** as a cybersecurity + AI portfolio project.

---

## What it detects

| Category | Checks |
|---|---|
| **Sender spoofing** | Reply-To and Return-Path mismatches, brand names on free email accounts (Gmail, Outlook…), SPF / DKIM / DMARC failures |
| **Lookalike domains** | Character swaps (`paypa1`, `rnicrosoft`), typos (`amazom`), brand plus extra words (`paypal-secure-login`), punycode (`xn--…`) |
| **Malicious links** | Links to raw IP addresses, URL shorteners, high-risk domain endings (`.xyz`, `.top`, `.zip`), the `@` URL trick, link text that shows one site but goes to another |
| **Social engineering** | Urgency and threats, requests for passwords, OTPs or card details, generic greetings |
| **Dangerous attachments** | Executable and script files, macro documents, disk images, and double extensions such as `invoice.pdf.exe` |
| **AI context checks** | Whether the story makes sense for the claimed sender, impersonated brand, attack type (credential theft, payment fraud, malware, BEC…), recommended actions |

Each rule adds risk points (capped at 100): **0–24 low**, **25–59 suspicious**, **60+ high**. When Claude is available, the final score blends both layers (60% AI, 40% rules). Strong technical red flags can't be overridden by a clean AI read.

## Bank / wallet scam messages (SMS & WhatsApp)

| Check | Example it catches |
|---|---|
| **OTP / PIN request** | "send your OTP code to verify", "share your PIN" (but not a real bank's "never share your OTP" warning) |
| **Organisation on a personal number** | A message claiming to be HBL or JazzCash sent from `0300-1234567` instead of a short code |
| **Fake bank or wallet website** | `easypaisa-verify.site`, `jazzcash-rewards.top`, lookalikes of bank domains. Official domains such as `hbl.com` and `jazzcash.com.pk` are allowed |
| **Fee or money request** | "pay Rs 500 registration fee" to release a BISP / Ehsaas payment |
| **App install** | `.apk` links, AnyDesk / TeamViewer requests |
| **Pressure** | "your account will be blocked", "within 24 hours", "immediately", prize and lucky-draw openings |
| **Call-back to a mobile number** | "Call 0321…" instead of a UAN or toll-free helpline |

Claude gets a separate fraud-analyst prompt that knows these local scam patterns and tells the customer the safe next step (call the number on the card, report the sender to PTA at 9000).

## Security design

- **Prompt-injection resistant.** Email and message content is untrusted. It is wrapped in `<email>` or `<message>` tags, and Claude is told never to follow instructions inside it. An email that tries to instruct an AI reviewer is itself treated as a red flag.
- **Structured output.** Claude must answer in a fixed JSON schema (verdict, confidence, red flags, actions), so the app never has to guess at free text.
- **Fails safe.** If the AI is unavailable (no credentials, rate limit, network, refusal), the app still returns the rule-based verdict and shows why AI was skipped.
- **No data stored.** Emails are analysed in memory only. Nothing is saved to disk.
- **Input limits.** Uploads are capped at 2 MB, and oversized emails are rejected for AI analysis rather than silently cut.

## Screenshots

_Add screenshots here: the scan form and a phishing result._

## Getting started

Requires Python 3.10+.

```bash
git clone https://github.com/TAYABANI/phishguard.git
cd phishguard
python -m venv .venv
.venv\Scripts\activate          # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
```

**Connect Claude (optional, for AI analysis).** Sign in with the Anthropic CLI using `ant auth login`, or set an API key from the [Claude Console](https://platform.claude.com/):

```bash
set ANTHROPIC_API_KEY=your-key      # Windows  (macOS/Linux: export ANTHROPIC_API_KEY=your-key)
```

Without credentials, PhishGuard still works using the rule-based checks only.

### Web app

```bash
python app.py
```

Open http://127.0.0.1:5000, then paste an email, upload a `.eml` file, or pick one of the samples. Switch to the **SMS / WhatsApp** tab to check a text message.

> **Tip:** to get the full email with headers in Gmail, open the email, click **⋮ → Show original**, and copy everything. In Outlook: **File → Properties → Internet headers**.

### Command line

```bash
python cli.py samples/paypal_credential_phish.eml          # rules + Claude
python cli.py samples/paypal_credential_phish.eml --no-ai  # rules only
python cli.py email.eml --json                             # full JSON report
python cli.py samples/sms/bisp_prize_fee.txt --sms --no-ai # check an SMS (first line "From: <sender>")
```

The CLI exits with code `1` for phishing, so it can be used in scripts.

### Tests

```bash
python -m unittest -v
```

22 tests cover the email parser, lookalike-domain detection (including no false positives on real brand domains), each sample's verdict, URL tricks, and the SMS rules (OTP requests, "never share" warnings, short codes vs mobile numbers, fake bank domains, APK links).

## Project structure

```
detector/
  parser.py      Parses .eml files or pasted text: headers, body, links (shown text vs real URL), attachments
  heuristics.py  Rule-based email checks and risk scoring
  sms.py         Bank / wallet scam rules for SMS and WhatsApp
  ai.py          Claude analysis: system prompts, JSON schema, error handling
  __init__.py    scan() and scan_message(): run both layers and combine the verdict
app.py           Flask web interface
cli.py           Command-line interface
templates/       Web page
samples/         Example emails: credential phish, malware attachment, legitimate newsletter
samples/sms/     Example messages: HBL OTP scam, BISP fee scam, JazzCash fake app, real HBL alert
tests/           Unit tests
```

## Tech

Python · Flask · Claude API (`claude-opus-5-5`, structured outputs, server-side refusal fallback) · Python `email` module · unittest

## Possible next steps

- Check links against threat-intelligence feeds (VirusTotal, URLhaus, PhishTank)
- Look up domain age with WHOIS (new domains are a strong phishing signal)
- Gmail or Outlook add-in, so users can scan with one click
- Bulk scanning of a mailbox export for a SOC team
- Android app that checks incoming SMS automatically
- Database of reported scam numbers

## Disclaimer

PhishGuard is a learning and portfolio project. It helps you decide, but it is not a guarantee. When in doubt, don't click, and report the email to your IT or security team. The sample emails and messages are fictional, and their links, numbers and attachment are made up.
