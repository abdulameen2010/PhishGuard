import re
import json
from datetime import datetime
from urllib.parse import urlparse
from ipaddress import ip_address


SUSPICIOUS_PHRASES = [
    "verify your account",
    "account suspended",
    "account has been suspended",
    "unusual activity",
    "immediate action",
    "act immediately",
    "urgent action required",
    "your account will be closed",
    "confirm your password",
    "reset your password",
    "click here immediately",
    "payment failed",
    "your account is locked",
    "limited time",
    "you have won",
    "claim your prize",
    "send your password"
]

SENSITIVE_PHRASES = [
    "password",
    "credit card",
    "bank account",
    "social security",
    "one-time password",
    "otp",
    "login credentials",
    "bank details"
]

SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "ow.ly"
]


def add_finding(findings, message, points, safe=False):
    findings.append({
        "message": message,
        "points": points,
        "safe": safe
    })


def extract_domain(email):
    email = email.strip().lower()

    match = re.fullmatch(r"[^@\s]+@([^@\s]+)", email)

    return match.group(1) if match else None


def analyze_url(raw_url, findings):
    raw_url = raw_url.strip()

    if not raw_url:
        return

    if not re.match(r"^[a-z][a-z0-9+.-]*://", raw_url, re.I):
        raw_url = "https://" + raw_url

    try:
        parsed = urlparse(raw_url)
        hostname = parsed.hostname

        if not hostname:
            raise ValueError("Missing hostname")

        hostname = hostname.lower()

    except ValueError:
        add_finding(
            findings,
            f"A link could not be parsed: {raw_url}",
            8
        )
        return

    if parsed.scheme.lower() == "http":
        add_finding(
            findings,
            f"The link uses HTTP instead of HTTPS: {hostname}",
            8
        )

    if hostname in SHORTENERS:
        add_finding(
            findings,
            f"A URL shortening service was detected: {hostname}. Its final destination is hidden.",
            10
        )

    try:
        ip_address(hostname)

        add_finding(
            findings,
            f"The link uses an IP address instead of a normal domain: {hostname}",
            15
        )

    except ValueError:
        pass

    if "xn--" in hostname:
        add_finding(
            findings,
            f"The domain contains punycode: {hostname}",
            15
        )

    if parsed.username or parsed.password:
        add_finding(
            findings,
            f"The URL contains username/password information before the host: {hostname}",
            15
        )

    if len(hostname.split(".")) > 5:
        add_finding(
            findings,
            f"The link uses an unusually long subdomain structure: {hostname}",
            5
        )


def analyze_authentication(auth_text, findings):
    if not auth_text.strip():
        return

    checks = ["spf", "dkim", "dmarc"]

    for check in checks:
        expression = (
            rf"\b{check}\s*=\s*"
            r"(pass|fail|softfail|neutral|none|temperror|permerror)"
        )

        matches = re.findall(expression, auth_text, re.I)

        if not matches:
            continue

        results = [result.lower() for result in matches]

        if "fail" in results:
            add_finding(
                findings,
                f"{check.upper()} authentication failure was reported in the supplied header.",
                15
            )

        elif "softfail" in results:
            add_finding(
                findings,
                f"{check.upper()} returned softfail in the supplied header.",
                8
            )

        elif "pass" in results:
            add_finding(
                findings,
                f"{check.upper()} reported pass in the supplied header.",
                0,
                safe=True
            )

        else:
            add_finding(
                findings,
                f"{check.upper()} did not report a clear pass in the supplied header.",
                4
            )


def get_risk_level(score):
    if score >= 60:
        return {
            "title": "Potentially dangerous",
            "badge": "DANGEROUS",
            "description": "Multiple phishing indicators were detected."
        }

    if score >= 25:
        return {
            "title": "Suspicious email",
            "badge": "CAUTION",
            "description": "Some warning signs were detected."
        }

    return {
        "title": "No obvious danger detected",
        "badge": "LOW RISK",
        "description": "Few warning signs were detected. This does not guarantee safety."
    }


def analyze_email(email_data):
    """
    Analyze email information.

    Expected dictionary keys:
    sender, reply_to, subject, urls, auth_results, body
    """

    sender = email_data.get("sender", "").strip()
    reply_to = email_data.get("reply_to", "").strip()
    subject = email_data.get("subject", "").strip()
    urls_text = email_data.get("urls", "").strip()
    auth_results = email_data.get("auth_results", "")
    body = email_data.get("body", "")

    findings = []

    sender_domain = extract_domain(sender)
    reply_domain = extract_domain(reply_to)

    if sender and not sender_domain:
        add_finding(
            findings,
            "The sender email address does not appear to be valid.",
            8
        )

    if reply_to and not reply_domain:
        add_finding(
            findings,
            "The Reply-To address does not appear to be valid.",
            8
        )

    if (
        sender_domain
        and reply_domain
        and sender_domain != reply_domain
    ):
        add_finding(
            findings,
            f"Sender and Reply-To use different domains: {sender_domain} and {reply_domain}.",
            20
        )

    combined_text = f"{subject}\n{body}".lower()

    for phrase in SUSPICIOUS_PHRASES:
        if phrase in combined_text:
            add_finding(
                findings,
                f'Potentially manipulative or urgent wording detected: "{phrase}".',
                7
            )

    for phrase in SENSITIVE_PHRASES:
        if phrase in combined_text:
            add_finding(
                findings,
                f'The email mentions sensitive information: "{phrase}".',
                5
            )

    urls = re.split(r"\s+", urls_text)

    urls = [url.strip() for url in urls if url.strip()]

    for url in urls:
        analyze_url(url, findings)

    analyze_authentication(auth_results, findings)

    if not sender:
        add_finding(
            findings,
            "No sender address was supplied.",
            3
        )

    if not urls:
        add_finding(
            findings,
            "No links were supplied for URL inspection.",
            0,
            safe=True
        )

    if not auth_results.strip():
        add_finding(
            findings,
            "No authentication results were supplied.",
            0,
            safe=True
        )

    score = min(
        100,
        sum(finding["points"] for finding in findings)
    )

    risk = get_risk_level(score)

    return {
        "date": datetime.now().isoformat(timespec="seconds"),
        "score": score,
        "verdict": risk["badge"],
        "title": risk["title"],
        "description": risk["description"],
        "findings": findings
    }


if __name__ == "__main__":

    print("=" * 45)
    print("          PHISHGUARD PYTHON TEST")
    print("=" * 45)

    sample_email = {
        "sender": "security@company-example.com",
        "reply_to": "support@unknown-example.net",
        "subject": "URGENT: Verify your account immediately",
        "urls": "http://192.0.2.10/login\nhttps://bit.ly/example",
        "auth_results": "spf=fail; dkim=fail; dmarc=fail",
        "body": (
            "Your account has been suspended due to unusual activity. "
            "Confirm your password immediately."
        )
    }

    report = analyze_email(sample_email)

    print(json.dumps(report, indent=4))
