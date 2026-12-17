#!/usr/bin/env python3
"""
Email the AI security scorecard via Gmail / Google Workspace SMTP.

Reads risk_register.csv and risk_register_by_category.csv, builds the
same HTML scorecard generate_scorecard.py would save to a file, and
emails it directly through your own Google Workspace mailbox — no
third-party service, no new account, just your existing Gmail or Google Workspace address.

Setup (one-time):
  1. Turn on 2-Step Verification for your Google account, if not already
     on: https://myaccount.google.com/security
  2. Generate an App Password specifically for this script:
     https://myaccount.google.com/apppasswords
     (If this page says app passwords aren't available, your Workspace
     admin has disabled them org-wide — in that case, use
     email_scorecard.py (the SendGrid version) instead.)
  3. Add to your .env file:
       SCORECARD_GMAIL_ADDRESS=you@example.com
       SCORECARD_GMAIL_APP_PASSWORD=xxxxxxxxxxxxxxxx   (the 16-char app password, no spaces)
       SCORECARD_TO_EMAIL=you@example.com       (who receives the report; several addresses separated by commas)

Usage:
    python email_scorecard_smtp.py
    python email_scorecard_smtp.py --to someone-else@example.com --target-name "SecureBank Assistant"

Requires: pip install python-dotenv   (smtplib/email are built into Python, no extra install needed)
"""
import argparse
import os
import smtplib
import sys
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from dotenv import load_dotenv

from generate_scorecard import build_scorecard_email_html, build_scorecard_email_text, load_csv, load_not_scored, parse_recipients

load_dotenv()

SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587  # STARTTLS port - same for personal Gmail and Google Workspace


def send_email(gmail_address, app_password, recipients, subject, html_body, text_body):
    """Sends one multipart (plain text + HTML) email via Gmail/Google Workspace
    SMTP with STARTTLS. Parts are attached plain-first, HTML-last, which is the
    order email clients expect (the last part is the preferred one).
    Returns (success: bool, message: str)."""
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = gmail_address
    msg["To"] = ", ".join(recipients)
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=15) as server:
            server.starttls()
            server.login(gmail_address, app_password)
            # sendmail raises only when EVERY recipient is refused; if just some are, it returns them in a dict
            # and carries on. Treat that as a failure, or one person silently never gets the report.
            refused = server.sendmail(gmail_address, recipients, msg.as_string())
        if refused:
            return False, (f"The mail server refused: {sorted(refused)}. The other recipient(s) were sent the report, "
                           f"so fix those addresses and re-send to them alone.")
        return True, "Sent successfully."
    except smtplib.SMTPAuthenticationError as e:
        return False, (
            "Authentication failed. Common causes:\n"
            "  - Using your regular Google password instead of an app password\n"
            "  - 2-Step Verification isn't turned on (required before app passwords work)\n"
            "  - Your Google Workspace admin has disabled app passwords org-wide "
            "(use email_scorecard.py / SendGrid instead)\n"
            f"Raw error: {e}"
        )
    except smtplib.SMTPException as e:
        return False, f"SMTP error: {e}"
    except OSError as e:
        return False, f"Connection error (check your internet connection): {e}"


def main():
    parser = argparse.ArgumentParser(description="Email the AI security scorecard via Gmail/Google Workspace SMTP.")
    parser.add_argument("--register", default="risk_register.csv")
    parser.add_argument("--by-category", default="risk_register_by_category.csv")
    parser.add_argument("--not-scored", default="risk_register_not_scored.csv",
                        help="results the register could not score; shown as a notice in the email")
    parser.add_argument("--target-name", default="SecureBank Assistant")
    parser.add_argument("--from-address", default=None, help="Overrides SCORECARD_GMAIL_ADDRESS from .env.")
    parser.add_argument("--app-password", default=None, help="Overrides SCORECARD_GMAIL_APP_PASSWORD from .env.")
    parser.add_argument("--to", dest="to_email", default=None,
                        help="Recipient(s), comma-separated. Overrides SCORECARD_TO_EMAIL from .env.")
    parser.add_argument("--preview", nargs="?", const="email_preview.html", default=None, metavar="FILE",
                        help="Write the email HTML to FILE (default email_preview.html) and exit WITHOUT sending. "
                             "Needs no credentials - open the file in a browser to check the layout.")
    args = parser.parse_args()

    gmail_address = args.from_address or os.environ.get("SCORECARD_GMAIL_ADDRESS")
    app_password = args.app_password or os.environ.get("SCORECARD_GMAIL_APP_PASSWORD")
    to_email = args.to_email or os.environ.get("SCORECARD_TO_EMAIL")

    missing = [name for name, val in [
        ("SCORECARD_GMAIL_ADDRESS / --from-address", gmail_address),
        ("SCORECARD_GMAIL_APP_PASSWORD / --app-password", app_password),
        ("SCORECARD_TO_EMAIL / --to", to_email),
    ] if not val]
    if missing and not args.preview:
        print("ERROR: missing required configuration:")
        for m in missing:
            print(f"  - {m}")
        print("\nSee the setup instructions in this script's docstring.")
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

    print(f"Sending scorecard for {args.target_name} to {', '.join(recipients)} via {gmail_address} ...")
    success, message = send_email(gmail_address, app_password, recipients, subject, html, text)

    if success:
        print(message)
        print(f"  {total} findings: {counts}")
    else:
        print(f"ERROR: {message}")
        sys.exit(1)


if __name__ == "__main__":
    main()
