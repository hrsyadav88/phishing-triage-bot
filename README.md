# 🎣 AI Phishing Triage Bot

> Auto verdict in seconds. **Automation + AI Logic + Detection + Report.**

A SOC automation tool that reads suspicious emails (`.eml`), scores them against 20+ phishing indicators, extracts IOCs, and produces a verdict with a recommended action. It replaces the repetitive first-pass work a Tier-1 analyst does on every reported email.

## Why this project
SOC teams receive hundreds of user-reported phishing emails a day. Manually checking headers, links and attachments takes 10-15 minutes each. This bot does the first pass in under a second, so analysts only spend time on the emails that matter.

## How it works

```
 .eml file(s)
     |
     v
[1. Ingest]  parse headers, body (text + HTML), attachments
     |
     v
[2. Detect]  rule engine adds points per red flag  ->  score 0-100
     |
     v
[3. AI note] (optional) LLM explains the verdict in plain English
     |
     v
[4. Report]  JSON + Markdown report, IOCs, recommended action
```

| Score | Verdict | Recommended action |
|-------|---------|--------------------|
| 60-100 | 🔴 MALICIOUS | Quarantine, block IOCs, notify user |
| 30-59 | 🟠 SUSPICIOUS | Escalate to analyst |
| 0-29 | 🟢 BENIGN | Release / close ticket |

## Detection rules

| Category | What it checks |
|----------|----------------|
| Email auth | SPF, DKIM, DMARC fail / none / missing |
| Sender | Reply-To and Return-Path mismatch, display-name spoofing (e.g. "PayPal" from a random domain), free-mail impersonation |
| Links | Raw-IP URLs, URL shorteners, punycode domains, risky TLDs, brand lookalike domains, `user@host` tricks, link text vs real destination mismatch |
| Attachments | Dangerous extensions (`.exe`, `.js`, `.iso`, `.lnk`, macro docs...), double extensions like `invoice.pdf.exe` |
| Content | Urgency and pressure language ("verify within 24 hours") |

## Quick start

Requires only **Python 3.8+**. No packages to install.

```bash
git clone https://github.com/hrsyadav88/phishing-triage-bot.git
cd phishing-triage-bot

python triage.py samples            # triage a folder
python triage.py samples/phish_paypal.eml --json   # one file, JSON output
```

Optional AI note (needs an Anthropic API key):

```bash
set ANTHROPIC_API_KEY=your-key      # Windows CMD
export ANTHROPIC_API_KEY=your-key   # Linux / macOS
python triage.py samples/phish_paypal.eml --ai
```

The program exits with code `2` if any email is MALICIOUS, so it can be used in cron jobs or SOAR playbooks.

## Example output

```
FILE                     VERDICT     SCORE  TOP REASON
benign_newsletter.eml    BENIGN          0  -
phish_paypal.eml         MALICIOUS     100  display_name_spoof
suspicious_invoice.eml   SUSPICIOUS     41  urgency_language
```

Sample report for `phish_paypal.eml`:

- +25 `display_name_spoof`: display name claims "paypal" but sender domain is `paypa1-secure.xyz`
- +25 `ip_url`: link points to raw IP `185.220.101.5`
- +25 `link_text_mismatch`: shows `www.paypal.com/verify` but goes elsewhere
- +20 `reply_to_mismatch`, +15 `spf_fail`, +15 `dmarc_fail`

## Project structure

```
phishing-triage-bot/
├── triage.py        # ingest, detect, AI note, report
├── samples/         # test emails (phishing, suspicious, benign)
├── reports/         # created automatically when reports are generated
└── README.md
```

## Roadmap

- [ ] IOC enrichment with VirusTotal / URLhaus
- [ ] Read a phishing mailbox automatically (IMAP / Microsoft Graph)
- [ ] Slack/Teams alerts and auto-created TheHive/Jira cases
- [ ] Unit tests and precision/recall on a labeled dataset

## Disclaimer
Rule-based scoring can produce false positives and false negatives. Use it to speed up triage, not to replace analyst judgment. Sample emails are fabricated for testing.

## License
MIT
