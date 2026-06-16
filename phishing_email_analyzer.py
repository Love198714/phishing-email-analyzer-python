import re
import sys
from pathlib import Path
from datetime import datetime

REPORTS_FOLDER = Path("reports")
REPORT_FILE = REPORTS_FOLDER / "phishing_report.txt"

SUSPICIOUS_KEYWORDS = [
    "urgent", "verify your account", "password expired", "click here",
    "login immediately", "account suspended", "payment failed",
    "confirm your identity", "security alert", "unusual activity"
]

ATTACHMENT_KEYWORDS = [
    "invoice", "payment", "receipt", "document attached",
    "open the attachment", ".exe", ".zip", ".scr", ".js"
]

URL_PATTERN = re.compile(r"https?://[^\s]+")
IP_URL_PATTERN = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}[^\s]*")


def read_email_file(file_path):
    with open(file_path, "r", encoding="utf-8") as email_file:
        return email_file.read()


def extract_sender(email_text):
    for line in email_text.splitlines():
        if line.lower().startswith("from:"):
            return line.split(":", 1)[1].strip()
    return "Unknown"


def analyze_email(email_text):
    indicators = []
    risk_score = 0
    lower_text = email_text.lower()
    urls = URL_PATTERN.findall(email_text)
    ip_links = IP_URL_PATTERN.findall(email_text)
    sender = extract_sender(email_text)

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in lower_text:
            indicators.append(f"Suspicious keyword detected: {keyword}")
            risk_score += 10

    for keyword in ATTACHMENT_KEYWORDS:
        if keyword in lower_text:
            indicators.append(f"Attachment warning sign detected: {keyword}")
            risk_score += 10

    if urls:
        indicators.append(f"URL found: {', '.join(urls)}")
        risk_score += 10

    if ip_links:
        indicators.append(f"IP-based URL detected: {', '.join(ip_links)}")
        risk_score += 25

    if "http://" in lower_text:
        indicators.append("Non-secure HTTP link detected")
        risk_score += 10

    if "dear customer" in lower_text or "dear user" in lower_text:
        indicators.append("Generic greeting detected")
        risk_score += 10

    if any(word in sender.lower() for word in ["account-alert", "verify-login", "support-security"]):
        indicators.append(f"Suspicious sender pattern detected: {sender}")
        risk_score += 15

    if risk_score >= 70:
        risk_level = "HIGH"
    elif risk_score >= 40:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return sender, urls, indicators, risk_score, risk_level


def create_report(sender, urls, indicators, risk_score, risk_level):
    REPORTS_FOLDER.mkdir(exist_ok=True)
    lines = [
        "PHISHING EMAIL ANALYSIS REPORT",
        "=" * 35,
        f"Report created: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        f"Sender: {sender}",
        f"Risk Level: {risk_level}",
        f"Risk Score: {risk_score}",
        "",
        "URLS FOUND",
        "-" * 35
    ]

    lines.extend(urls if urls else ["No URLs found."])
    lines.extend(["", "INDICATORS FOUND", "-" * 35])

    if indicators:
        lines.extend([f"- {item}" for item in indicators])
    else:
        lines.append("No phishing indicators found.")

    lines.extend(["", "RECOMMENDED SOC ACTION", "-" * 35])

    if risk_level == "HIGH":
        lines.append("Escalate to SOC Tier 2, block URLs/domains, and notify affected user.")
    elif risk_level == "MEDIUM":
        lines.append("Review sender, URLs, and attachments before allowing user interaction.")
    else:
        lines.append("Document findings and continue monitoring.")

    report = "\n".join(lines)
    REPORT_FILE.write_text(report, encoding="utf-8")
    return report


def main():
    if len(sys.argv) != 2:
        print("Usage: python phishing_email_analyzer.py sample_emails/suspicious_email.txt")
        sys.exit(1)

    file_path = Path(sys.argv[1])
    if not file_path.exists():
        print(f"Error: File not found: {file_path}")
        sys.exit(1)

    email_text = read_email_file(file_path)
    sender, urls, indicators, risk_score, risk_level = analyze_email(email_text)
    report = create_report(sender, urls, indicators, risk_score, risk_level)
    print(report)
    print(f"\nReport saved to: {REPORT_FILE}")


if __name__ == "__main__":
    main()
