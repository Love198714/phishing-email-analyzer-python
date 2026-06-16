# Phishing Email Analyzer Python

A beginner-friendly SOC Analyst / Blue Team project that analyzes suspicious emails for phishing indicators.

## SOC Skills Demonstrated

- Phishing email analysis
- Indicator of Compromise (IOC) review
- Suspicious URL detection
- Email header review concepts
- Risk scoring
- Incident response documentation
- Python scripting

## Project Files

- `phishing_email_analyzer.py` - Main Python script
- `sample_emails/suspicious_email.txt` - Sample phishing email
- `sample_emails/clean_email.txt` - Sample clean email
- `reports/phishing_report.txt` - Report created after running the tool
- `requirements.txt` - Python requirements

## What This Tool Checks

1. Suspicious keywords
2. Urgent language
3. Suspicious URLs
4. IP-based links
5. Suspicious sender patterns
6. Attachment warning signs
7. Overall phishing risk score

## How to Run

```bash
python phishing_email_analyzer.py sample_emails/suspicious_email.txt
```

## Why This Project Matters

SOC Analysts often investigate phishing emails submitted by users. This project shows that you understand how to identify suspicious email indicators, document findings, and classify risk.
