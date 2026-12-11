"""PhishGuard web app: check an email, or an SMS / WhatsApp message, and get a verdict."""

from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, render_template, request

from detector import scan, scan_message

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB upload limit

SAMPLES_DIR = Path(__file__).parent / "samples"


def load_samples() -> dict[str, str]:
    return {p.stem.replace("_", " ").title(): p.read_text(encoding="utf-8") for p in sorted(SAMPLES_DIR.glob("*.eml"))}


def load_sms_samples() -> dict[str, dict[str, str]]:
    samples = {}
    for p in sorted((SAMPLES_DIR / "sms").glob("*.txt")):
        first, _, text = p.read_text(encoding="utf-8").partition("\n")
        samples[p.stem.replace("_", " ").title()] = {"sender": first.removeprefix("From:").strip(), "text": text.strip()}
    return samples


def render(**ctx):
    defaults = dict(mode="email", raw="", sender="", text="", report=None, error="", use_ai=True,
                    samples=load_samples(), sms_samples=load_sms_samples())
    return render_template("index.html", **(defaults | ctx))


@app.route("/", methods=["GET", "POST"])
def index():
    mode = request.values.get("mode", "email")
    mode = mode if mode in ("email", "sms") else "email"
    if request.method == "GET":
        return render(mode=mode)

    use_ai = request.form.get("use_ai") == "on"
    if mode == "sms":
        sender, text = request.form.get("sender", ""), request.form.get("text", "")
        if not text.strip():
            return render(mode=mode, sender=sender, use_ai=use_ai, error="Paste the message text first.")
        return render(mode=mode, sender=sender, text=text, use_ai=use_ai, report=scan_message(sender, text, use_ai=use_ai))

    raw, report, error = "", None, ""
    upload = request.files.get("eml_file")
    if upload and upload.filename:
        raw = upload.read().decode("utf-8", errors="replace")
    else:
        raw = request.form.get("raw_email", "")
    if raw.strip():
        report = scan(raw, use_ai=use_ai)
    else:
        error = "Paste an email or upload a .eml file first."

    return render(mode=mode, raw=raw, report=report, error=error, use_ai=use_ai)


@app.errorhandler(413)
def too_large(_):
    return render(error="That file is larger than 2 MB."), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
