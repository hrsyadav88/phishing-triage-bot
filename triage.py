#!/usr/bin/env python3
"""AI Phishing Triage Bot - auto verdict in seconds.

Pipeline: Automation (ingest .eml) -> Detection (rule scoring) ->
AI logic (optional LLM second opinion) -> Report (JSON + Markdown).

Usage:
    python3 triage.py samples/                # triage every .eml in a folder
    python3 triage.py mail.eml --json         # machine-readable output
    ANTHROPIC_API_KEY=... python3 triage.py mail.eml --ai   # add LLM analysis
Only the Python standard library is required.
"""
import argparse
import email
import json
import os
import re
import sys
import urllib.request
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

URGENCY = ["urgent", "immediately", "action required", "verify your account",
           "account suspended", "account will be closed", "within 24 hours",
           "password expires", "confirm your identity", "unusual sign-in",
           "payment failed", "final notice", "click here", "security alert"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "cutt.ly", "rb.gy", "shorturl.at"}
RISKY_TLDS = {"zip", "mov", "xyz", "top", "click", "gq", "tk", "ml", "cf", "work", "support"}
BAD_EXT = {"exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "jar", "iso", "img",
           "lnk", "hta", "docm", "xlsm", "html", "htm", "svg", "one"}
BRANDS = ["paypal", "microsoft", "office365", "google", "apple", "amazon",
          "netflix", "dhl", "fedex", "sbi", "hdfc", "icici", "linkedin", "facebook"]
FREE_MAIL = {"gmail.com", "outlook.com", "yahoo.com", "hotmail.com", "proton.me"}
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


class LinkParser(HTMLParser):
    """Collect (href, visible text) pairs from HTML bodies."""
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def host_of(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def base_domain(host):
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def parse_eml(path):
    msg = email.message_from_bytes(Path(path).read_bytes(), policy=policy.default)
    text, html, attachments = "", "", []
    for part in msg.walk():
        ctype = part.get_content_type()
        fname = part.get_filename()
        if fname:
            attachments.append(fname)
        elif ctype == "text/plain":
            text += part.get_content()
        elif ctype == "text/html":
            html += part.get_content()
    return msg, text, html, attachments


def analyze(path):
    msg, text, html, attachments = parse_eml(path)
    findings = []  # (points, rule, detail)

    def hit(points, rule, detail):
        findings.append({"points": points, "rule": rule, "detail": detail})

    # --- Sender / header checks ---
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    from_dom = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
    _, reply_addr = parseaddr(str(msg.get("Reply-To", "")))
    _, return_addr = parseaddr(str(msg.get("Return-Path", "")))
    reply_dom = reply_addr.split("@")[-1].lower() if "@" in reply_addr else ""
    return_dom = return_addr.split("@")[-1].lower() if "@" in return_addr else ""

    if reply_dom and reply_dom != from_dom:
        hit(20, "reply_to_mismatch", f"From {from_dom} but Reply-To {reply_dom}")
    if return_dom and return_dom != from_dom:
        hit(10, "return_path_mismatch", f"From {from_dom} but Return-Path {return_dom}")

    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", [])).lower()
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{mech}=(\w+)", auth)
        if m and m.group(1) in ("fail", "softfail", "none", "permerror"):
            hit(15 if m.group(1) == "fail" else 8, f"{mech}_{m.group(1)}", f"{mech.upper()} = {m.group(1)}")
    if not auth:
        hit(5, "no_auth_results", "No Authentication-Results header")

    name_l = from_name.lower()
    for b in BRANDS:
        if b in name_l and b not in from_dom:
            hit(25, "display_name_spoof", f"Display name claims '{b}' but sender domain is {from_dom}")
            break
    if from_dom in FREE_MAIL and any(b in name_l for b in BRANDS + ["support", "security", "helpdesk", "it team"]):
        hit(10, "freemail_impersonation", f"Official-sounding name via {from_dom}")

    # --- Content checks ---
    subject = str(msg.get("Subject", ""))
    blob = f"{subject}\n{text}\n{re.sub('<[^>]+>', ' ', html)}".lower()
    hits = [k for k in URGENCY if k in blob]
    if hits:
        hit(min(5 * len(hits), 20), "urgency_language", ", ".join(hits[:5]))

    # --- URL checks ---
    links = LinkParser()
    links.feed(html or "")
    urls = set(URL_RE.findall(text)) | {h for h, _ in links.links if h and h.startswith("http")}
    iocs = {"urls": sorted(urls), "domains": set(), "ips": set(), "attachments": attachments}
    for url in urls:
        h = host_of(url)
        iocs["domains"].add(h)
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", h):
            iocs["ips"].add(h)
            hit(25, "ip_url", f"URL uses raw IP: {url[:60]}")
        elif h in SHORTENERS:
            hit(10, "url_shortener", h)
        elif h.startswith("xn--") or ".xn--" in h:
            hit(20, "punycode_domain", h)
        elif h.split(".")[-1] in RISKY_TLDS:
            hit(10, "risky_tld", h)
        for b in BRANDS:
            if b in h and not base_domain(h).startswith(b + "."):
                hit(25, "lookalike_domain", f"{h} imitates '{b}'")
                break
        if "@" in urlparse(url).netloc:
            hit(15, "userinfo_in_url", url[:60])
    for href, label in links.links:
        lm = re.search(r"([a-z0-9-]+\.)+[a-z]{2,}", label.lower())
        if lm and href.startswith("http") and base_domain(lm.group(0)) != base_domain(host_of(href)):
            hit(25, "link_text_mismatch", f"Shows '{label[:40]}' but goes to {host_of(href)}")

    # --- Attachment checks ---
    for name in attachments:
        parts = name.lower().split(".")
        if len(parts) > 2 and parts[-1] in BAD_EXT:
            hit(30, "double_extension", name)
        elif parts[-1] in BAD_EXT:
            hit(25, "dangerous_attachment", name)

    score = min(sum(f["points"] for f in findings), 100)
    verdict = "MALICIOUS" if score >= 60 else "SUSPICIOUS" if score >= 30 else "BENIGN"
    action = {"MALICIOUS": "Quarantine + block IOCs + notify user",
              "SUSPICIOUS": "Escalate to analyst for manual review",
              "BENIGN": "Release / close ticket"}[verdict]
    return {
        "file": str(path), "from": str(msg.get("From", "")), "subject": subject,
        "score": score, "verdict": verdict, "recommended_action": action,
        "findings": sorted(findings, key=lambda f: -f["points"]),
        "iocs": {k: sorted(v) if isinstance(v, set) else v for k, v in iocs.items()},
        "_body": (text or re.sub("<[^>]+>", " ", html))[:3000],
    }


def ai_opinion(result):
    """Optional LLM second opinion (set ANTHROPIC_API_KEY). Plain-English summary."""
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return "AI step skipped (set ANTHROPIC_API_KEY to enable)."
    prompt = ("You are a SOC analyst. In 3 sentences, explain why this email is or is not "
              "phishing and what the analyst should do.\n\n"
              f"From: {result['from']}\nSubject: {result['subject']}\n"
              f"Rule findings: {json.dumps(result['findings'])}\nBody:\n{result['_body']}")
    body = json.dumps({"model": os.environ.get("TRIAGE_MODEL", "claude-sonnet-5-5"),
                       "max_tokens": 300,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", body, {
        "x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)["content"][0]["text"]
    except Exception as e:  # never let the AI step break triage
        return f"AI step failed: {e}"


def markdown(r):
    icon = {"MALICIOUS": "🔴", "SUSPICIOUS": "🟠", "BENIGN": "🟢"}[r["verdict"]]
    out = [f"# {icon} {r['verdict']} (score {r['score']}/100)",
           f"**From:** {r['from']}  \n**Subject:** {r['subject']}  \n**Action:** {r['recommended_action']}", "",
           "## Why"]
    out += [f"- `+{f['points']}` **{f['rule']}**: {f['detail']}" for f in r["findings"]] or ["- No red flags"]
    out += ["", "## IOCs"]
    i = r["iocs"]
    out += [f"- Domains: {', '.join(i['domains']) or '-'}", f"- IPs: {', '.join(i['ips']) or '-'}",
            f"- Attachments: {', '.join(i['attachments']) or '-'}"]
    if r.get("ai_summary"):
        out += ["", "## AI Analyst Note", r["ai_summary"]]
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="AI Phishing Triage Bot")
    ap.add_argument("target", help=".eml file or folder of .eml files")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--ai", action="store_true", help="add LLM analyst note")
    ap.add_argument("--out", default="reports", help="report folder")
    a = ap.parse_args()

    t = Path(a.target)
    files = sorted(t.glob("*.eml")) if t.is_dir() else [t]
    Path(a.out).mkdir(exist_ok=True)
    rows = []
    for f in files:
        r = analyze(f)
        if a.ai:
            r["ai_summary"] = ai_opinion(r)
        r.pop("_body")
        (Path(a.out) / f"{f.stem}.json").write_text(json.dumps(r, indent=2), encoding="utf-8")
        (Path(a.out) / f"{f.stem}.md").write_text(markdown(r), encoding="utf-8")
        rows.append(r)
        if a.json:
            print(json.dumps(r, indent=2))
    if not a.json:
        print(f"{'FILE':28} {'VERDICT':11} SCORE  TOP REASON")
        for r in rows:
            top = r["findings"][0]["rule"] if r["findings"] else "-"
            print(f"{Path(r['file']).name:28} {r['verdict']:11} {r['score']:>5}  {top}")
        print(f"\nReports saved in ./{a.out}/")
    sys.exit(2 if any(r["verdict"] == "MALICIOUS" for r in rows) else 0)


if __name__ == "__main__":
    main()
