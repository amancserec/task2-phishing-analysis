# Task 2: Phishing Email Analysis

## Objective
Identify phishing characteristics in a suspicious email sample using header analysis, URL inspection, and content analysis.

## Dataset
A realistic phishing email sample impersonating Amazon Security Team, delivered to `victim@gmail.com`.

## Repository Structure
```
├── sample_email/
│   └── phishing_email.eml       # Raw phishing email sample
├── analysis/
│   └── analyze_phishing.py      # Python analysis script
├── output/
│   ├── phishing_analysis_report.txt  # Full human-readable report
│   └── indicators.json               # Structured indicator data
└── README.md
```

## How to Run
```bash
python3 analysis/analyze_phishing.py
```

## Tools Used
- **Python email.parser** — RFC 5322 email header parsing
- **SPF/DKIM/DMARC analysis** — Email authentication verification
- **URL analysis** — Domain comparison, query parameter extraction
- **Content analysis** — Language pattern matching, urgency/threat detection

## Phishing Indicators Found (13 total)

### 🔴 Critical Indicators
1. **Domain Spoofing** — Sender domain `amaz0n-security-update.com` impersonates Amazon
2. **DMARC FAIL** — Domain authentication completely failed
3. **No DKIM Signature** — Message not cryptographically signed
4. **Phishing URL** — Credential harvesting link with tracking parameters (`token`, `uid`)

### 🟡 Authentication Failures
5. **SPF NONE** — No SPF record for the sending domain
6. **Return-Path Mismatch** — Envelope sender differs from From header
7. **Message-ID Domain Mismatch** — Message-ID doesn't match sender domain

### 🟠 Social Engineering
8. **Urgency Language** — "immediately", "24 hours", "permanent", "suspended", "closed"
9. **Threatening Language** — "TEMPORARILY SUSPENDED", "PERMANENTLY CLOSED"
10. **Action Demands** — "click", "verify", "update" — forcing user action

### 🔵 Technical Anomalies
11. **PHP Mailer** — `X-Mailer: PHP/8.1.2` — common in phishing scripts
12. **Fictitious Phone** — 1-800-555-0199 is a fake toll-free number
13. **Typosquatting** — Uses 'amaz0n' (zero) instead of 'amazon' (letter o)

## Key Findings

### Email Authentication: COMPLETE FAIL
| Mechanism | Result | Meaning |
|-----------|--------|---------|
| SPF | NONE | No sender policy defined |
| DKIM | NONE | Message not signed |
| DMARC | FAIL | Domain verification rejected |

### Risk Level: 🔴 HIGH
This email exhibits ALL major phishing indicators and should NEVER be trusted.

### Recommendations
1. DO NOT click any links in suspicious emails
2. DO NOT reply or provide personal information
3. Verify sender by going directly to the official website
4. Report as phishing to your email provider
5. Enable 2FA on all important accounts
