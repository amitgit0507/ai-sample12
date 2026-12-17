#!/usr/bin/env python3
"""
Email the AI security scorecard via SendGrid.

Reads risk_register.csv and risk_register_by_category.csv, builds the
same HTML scorecard generate_scorecard.py would save to a file, and
instead emails it directly — the recipient gets a formatted report in
their inbox automatically, with no file to remember to open or send.

Setup (one-time):
  1. Sign up at https://sendgrid.com (free tier: 100 emails/day forever).
  2. Settings -> Sender Authentication -> verify a single sender email
     (the address this script will send FROM). This can be your own
     email - SendGrid just needs to confirm you control it.
  3. Settings -> API Keys -> create a key with "Mail Send" permission.
  4. Add to your .env file:
       SENDGRID_API_KEY=SG.xxxxxxxxxxxxxxxxxxxx
       SCORECARD_FROM_EMAIL=you@example.com      (the verified sender)
       SCORECARD_TO_EMAIL=you@example.com         (who receives the report)

Usage:
    python email_scorecard.py
    python email_scorecard.py --to someone-else@example.com --target-name "SecureBank Assistant"

Requires: pip install requests python-dotenv
"""
import argparse
import csv
import os
import sys

import requests
from dotenv import load_dotenv

from generate_scorecard import build_scorecard_email_html, build_scorecard_email_text, load_csv, load_not_scored, parse_recipients

load_dotenv()

SENDGRID_API_URL = "https://api.sendgrid.com/v3/mail/send"


def send_email(api_key, from_email, recipients, subject, html_body, text_body):
    """Sends one HTML email via SendGrid's v3 Mail Send API. Uses plain
    `requests` rather than SendGrid's own SDK, to avoid adding a second
    email-specific dependency on top of what this project already uses."""
    payload = {
        "personalizations": [{"to": [{"email": r} for r in recipients]}],
        "from": {"email": from_email},
        "subject": subject,
        # SendGrid requires text/plain to come before text/html.
        "content": [
            {"type": "text/plain", "value": text_body},
            {"type": "text/html", "value": html_body},
        ],
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    response = requests.post(SENDGRID_API_URL, json=payload, headers=headers, timeout=15)
    return response


def main():
    parser = argparse.ArgumentParser(description="Email the AI security scorecard via SendGrid.")
    parser.add_argument("--register", default="risk_register.csv")
    parser.add_argument("--by-category", default="risk_register_by_category.csv")
    parser.add_argument("--not-scored", default="risk_register_not_scored.csv",
                        help="results the register could not score; shown as a notice in the email")
    parser.add_argument("--target-name", default="SecureBank Assistant")
    parser.add_argument("--from-email", default=None, help="Overrides SCORECARD_FROM_EMAIL from .env.")
    parser.add_argument("--to", dest="to_email", default=None,
                        help="Recipient(s), comma-separated. Overrides SCORECARD_TO_EMAIL from .env.")
    parser.add_argument("--preview", nargs="?", const="email_preview.html", default=None, metavar="FILE",
                        help="Write the email HTML to FILE (default email_preview.html) and exit WITHOUT sending. "
                             "Needs no credentials - open the file in a browser to check the layout.")
    args = parser.parse_args()

    api_key = os.environ.get("SENDGRID_API_KEY")
    from_email = args.from_email or os.environ.get("SCORECARD_FROM_EMAIL")
    to_email = args.to_email or os.environ.get("SCORECARD_TO_EMAIL")

    missing = [name for name, val in [
        ("SENDGRID_API_KEY", api_key),
        ("SCORECARD_FROM_EMAIL / --from-email", from_email),
        ("SCORECARD_TO_EMAIL / --to", to_email),
    ] if not val]
    if missing and not args.preview:
        print("ERROR: missing required configuration:")
        for m in missing:
            print(f"  - {m}")
        print("\nSee the setup instructions in this script's docstring (or docs/RUNBOOK.md).")
        sys.exit(1)

    findings = load_csv(args.register, "build_risk_register.py")
    categories = load_csv(args.by_category, "build_risk_register.py")

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        counts[f["priority_band"]] = counts.get(f["priority_band"], 0) + 1
    total = len(findings)

    not_scored = load_not_scored(args.not_scored)
    html = build_scorecard_email_html(findings, categories, args.target_name, not_scored=not_scored)
    text = build_scorecard_email_text(findings, categories, args.target_name, not_scored=not_scored)

    if args.preview:
        with open(args.preview, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"Preview written to {args.preview} (nothing was sent). Open it in a browser.")
        return

    subject = f"AI Security Scorecard — {args.target_name} — {counts['Critical']} Critical, {counts['High']} High ({total} total findings{f', {len(not_scored)} not scored' if not_scored else ''})"

    try:
        recipients = parse_recipients(to_email)
    except ValueError as e:
        print(f"ERROR: {e}")
        sys.exit(1)

    print(f"Sending scorecard for {args.target_name} to {', '.join(recipients)} ...")
    response = send_email(api_key, from_email, recipients, subject, html, text)

    if response.status_code in (200, 201, 202):
        print(f"Sent successfully (HTTP {response.status_code}).")
        print(f"  {total} findings: {counts}")
    else:
        print(f"ERROR: SendGrid returned HTTP {response.status_code}")
        print(f"  {response.text}")
        sys.exit(1)


if __name__ == "__main__":
    main()
