# Lightweight Reflected & Stored XSS Scanner

**xss_scanner.py** — an educational Python tool to discover simple reflected and stored Cross‑Site Scripting (XSS) issues on a target website.

> ⚠️ **Legal & Ethical**: Use this tool **only** on targets you own or have explicit written permission to test. Unauthorized scanning or exploitation is illegal and unethical and may result in civil or criminal penalties.

---

## Project overview

This repository contains a single-file scanner (`xss_scanner.py`) that performs a lightweight crawl of a single host, extracts links and HTML forms, and attempts to discover **reflected** and **stored** XSS using safe, non-destructive payloads. It is intentionally simple and educational — designed for learning, demos, and integration into larger workflows after proper hardening and permission.

### Key features

- Simple same-domain crawler (link discovery limited by `--max-pages`).
- Extraction of HTML forms and inputs (input names, types, default values).
- Reflected XSS tests by injecting payloads into URL query parameters and form fields (GET/POST).
- Stored XSS tests by submitting payloads to POST forms and re-checking pages for persistent reflection.
- JSON report output summarizing findings.
- CLI options for timeouts, delays, crawling behavior, and output file.

---

## Dependencies

- Python 3.8+
- `requests` (HTTP client)
- `beautifulsoup4` (HTML parsing)

Install quickly with:

```bash
pip install requests beautifulsoup4
```

> Optionally, for JavaScript-rendered sites you can integrate Selenium (not included by default). See **Advanced / JS-heavy sites** below.

---

## Quick Start (🚀)

1. Clone or download the repository.
2. Install dependencies: `pip install requests beautifulsoup4`.
3. Run a quick, single-page scan (no crawling):

```bash
python xss_scanner.py --url "https://example.com/search?q=test" --no-crawl --output quick_report.json
```

4. Run a small crawl across the target domain (example):

```bash
python xss_scanner.py --url "https://example.com/" --max-pages 30 --delay 0.5 --output site_report.json
```

The scanner writes a JSON report (`xss_report.json` by default) containing the target and an array of `findings` with details for each confirmed reflection/persistence.

---

## Usage examples (🧰)

```
python xss_scanner.py --url "https://vulnerable.local/" --max-pages 50 --delay 1 --output findings.json

# analyze only the provided URL (no crawling) and only forms
python xss_scanner.py --url "https://vulnerable.local/login" --no-crawl --output login_report.json

# disable stored tests (only reflected)
python xss_scanner.py --url "https://vulnerable.local/" --no-stored --output refl.json
```

### CLI options explained

- `--url`: (required) Target URL to analyze. Include `http://` or `https://`.
- `--max-pages`: Maximum number of pages to crawl (default: 50).
- `--timeout`: HTTP request timeout in seconds (default: 10).
- `--delay`: Delay between requests in seconds (default: 0.5).
- `--no-crawl`: Don't follow links — only test the provided URL.
- `--no-forms`: Skip form extraction and testing.
- `--no-reflected`: Skip reflected XSS testing.
- `--no-stored`: Skip stored XSS testing.
- `--output`: Path to JSON output file (default: `xss_report.json`).
- `--user-agent`: Override the default User-Agent header.

---

## How it works — internals (high level)

1. **Crawling**: The scanner starts from the provided URL and performs a breadth-first crawl limited to the same domain and `--max-pages`. It normalizes links and ignores `mailto:` and `javascript:` links.

2. **Extraction**: For each fetched page, the scanner uses BeautifulSoup to extract `<a href>` links and `<form>` elements. For forms it collects action, method and inputs (name, type, default value).

3. **Reflected XSS testing**:
   - For URLs with query parameters, the scanner replaces each parameter value (one at a time) with a set of safe payloads and requests the resulting URL.
   - For forms (GET or POST), it fills text-like inputs with payloads and submits the form.
   - Detection: a simple heuristic checks whether the payload appears verbatim in the response body (unescaped), or certain reflection patterns (script tags, onerror, svg/onload). If found, a `reflected` finding is recorded.

4. **Stored XSS testing**:
   - For POST forms, the scanner submits payloads and then re-fetches pages (the form page and optionally other candidate pages) to see if the payload persists in subsequent responses.
   - If the payload can be observed in a later page load, a `stored` finding is recorded.

5. **Reporting**: Findings are aggregated into a JSON object with fields such as `type` (reflected/stored), `url`, `param` or `form`, `payload`, and HTTP `status`.

---

## Payloads and detection

This scanner uses a small, opinionated set of non-destructive payloads such as:

- `<script>alert(1)</script>`
- `\"<script>alert(1)</script>` (attribute-escape attempt)
- `<img src=x onerror=alert(1)>`
- `'><svg/onload=alert(1)>`

These are for detection only. The detection relies on finding the payload text in the response; this is a **heuristic** and will produce false positives and false negatives. Always review each finding manually and verify in an authorized testing environment.

---

## Logging & Alerts (📜)

The script prints progress messages to stdout for crawl and test actions (for example: `[crawl] GET https://...`, `[form] submitting to ...`, `[found] Reflected XSS ...`).

- You can redirect STDOUT to a file if you want a persistent log:

```bash
python xss_scanner.py --url "https://example.com/" > scan.log
```

- The JSON report contains the structured results you can feed into other tools or alerting systems.

---

## Auto-blocking (🛡️) — NOT included by default

**Auto-blocking or automatic remediation is intentionally NOT included.** Modifying remote systems (blocking IPs, rate limiting, or altering server behavior) without authorization can cause outages and legal issues.

If you want to integrate a defensive workflow (for systems you own), consider these safer patterns:

- Run the scanner in a staging environment first.
- Feed findings into an internal triage queue (e.g., JIRA/GitHub issues) with human review before any automated blocking.
- Build rate-limited, reversible mitigations (temporary WAF rules) and monitor carefully.

---

## Limitations & false positives

- The scanner does not execute JavaScript — it only inspects raw HTML returned by the server. Many modern apps render content client-side; use Selenium for those.
- Detection is based on simple string matching; some applications escape or filter payloads in ways this scanner cannot detect.
- The scanner ignores CSRF tokens and advanced form flows; in some cases submissions will fail silently or be rejected.
- No authentication handling is included. If you need to test authenticated areas, you must extend the script to handle login flows or session cookies.

---

## Advanced / JS-heavy sites

To test Single-Page Applications (SPA) or pages where content is injected by JavaScript, integrate a headless browser (Selenium + Chrome/Firefox) and render pages fully before extracting links and forms. Suggested steps:

1. Add a Selenium helper to load a page, wait for network idle or a selector, then retrieve `driver.page_source`.
2. Feed the rendered HTML to the existing parsing functions.
3. Use the session cookies from the browser for subsequent `requests` calls or perform form submissions via Selenium.

I can provide a ready-to-drop Selenium integration if you want — tell me whether you prefer Chrome (chromedriver) or Firefox (geckodriver).

---

## Concurrency & performance

The scanner is single-threaded to keep behavior simple and safe. For large targets you can add concurrency (threads or async) to speed up crawling and tests, but take these precautions:

- Respect the target's `robots.txt` and request rate limits.
- Add randomized delays and concurrency caps to avoid DoS-like behavior.
- Log progress and be prepared to stop quickly if unexpected behavior occurs.

---

## Extending the project

Ideas for improvements:

- Integrate Selenium for JS rendering.
- Add an extensible payload library categorized by context (HTML body, attributes, script context, cookies).
- Implement contextual detection heuristics (DOM-based reflection tests, attribute encoding checks, CSP header analysis).
- Add authentication support (login flows, token handling).
- Produce an HTML/Markdown report with screenshots for each finding.
- Add a `--verify` mode to run safe manual confirmation steps.

---

## Contribution & development notes

- The repository is intentionally small. Keep tests minimal and focus on safe behaviors.
- If you publish this on GitHub, include a clear `LEGAL.md` or `USAGE.md` that reiterates authorization requirements.

---

## License

Choose a license appropriate to you (MIT recommended for permissive open-source).

---

## Changelog (basic)

- v1.0: Initial educational single-file scanner with crawl, form extraction, reflected/stored tests, JSON reporting.

---

<!-- The rest of the file contains the original Python script -->

#!/usr/bin/env python3
"""
xss_scanner.py — Lightweight Reflected & Stored XSS scanner (educational)

Features:
- Crawl a single host (simple link discovery) and enumerate forms and query parameters
- Test reflected XSS by injecting payloads into GET/POST parameters and checking for reflection
- Test stored XSS by submitting payloads to forms then revisiting pages to see if payload persists
- Save JSON report, pretty-printed output and simple logging
- Optional --delay and --max-pages to limit crawl

WARNING / LEGAL: Use this tool ONLY on systems you own or are explicitly authorized to test.
Unauthorized scanning or exploitation is illegal and unethical.

Dependencies:
- requests
- beautifulsoup4

Install: pip install requests beautifulsoup4

Examples:
    python xss_scanner.py --url "https://example.com/search?q=test" --max-pages 50 --output report.json
    python xss_scanner.py --url "https://localhost:8000/" --forms --stored --delay 1

This script is educational. It tries to be careful (no brute-force) but may trigger webapp defenses.

"""

import argparse
import json
import sys
import time
import re
import urllib.parse as urlparse
from collections import deque
from typing import List, Dict, Tuple

import requests
from bs4 import BeautifulSoup


DEFAULT_USER_AGENT = "XSS-Scanner/1.0 (+https://example.com)"
PAYLOADS = [
    "<script>alert(1)</script>",
    '"><script>alert(1)</script>',
    "<img src=x onerror=alert(1)>",
    "\";alert(1);//",
    "'><svg/onload=alert(1)>",
]

REFLECTION_PATTERNS = [
    re.compile(re.escape(p), re.IGNORECASE) for p in ["<script>alert(1)", "onerror=alert(1)", "svg/onload=alert(1)"]
]


class Scanner:
    def __init__(self, base_url: str, headers: Dict = None, timeout: int = 10, max_pages: int = 100, delay: float = 0.5):
        self.base = base_url
        self.parsed_base = urlparse.urlparse(base_url)
        self.base_netloc = self.parsed_base.netloc
        self.scheme = self.parsed_base.scheme or "http"
        self.session = requests.Session()
        self.session.headers.update(headers or {"User-Agent": DEFAULT_USER_AGENT})
        self.timeout = timeout
        self.max_pages = max_pages
        self.delay = delay
        self.visited = set()
        self.report = {"target": base_url, "findings": []}

    def same_domain(self, url: str) -> bool:
        try:
            p = urlparse.urlparse(url)
            if not p.netloc:
                return True
            return p.netloc == self.base_netloc
        except Exception:
            return False

    def normalize(self, href: str) -> str:
        return urlparse.urljoin(self.base, href)

    def fetch(self, url: str, method: str = "GET", data: Dict = None, params: Dict = None) -> Tuple[int, str, requests.Response]:
        try:
            if method.upper() == "GET":
                r = self.session.get(url, params=params, timeout=self.timeout, allow_redirects=True, verify=False)
            else:
                r = self.session.post(url, data=data, timeout=self.timeout, allow_redirects=True, verify=False)
            return r.status_code, r.text, r
        except requests.RequestException as e:
            return 0, f"<error: {e}>", None

    def extract_links(self, html: str) -> List[str]:
        soup = BeautifulSoup(html, "html.parser")
        links = []
        for a in soup.find_all("a", href=True):
            href = a.get("href")
            if href and not href.startswith("mailto:") and not href.startswith("javascript:"):
                links.append(self.normalize(href.split('#')[0]))
        return links

    def extract_forms(self, html: str, url: str) -> List[Dict]:
        soup = BeautifulSoup(html, "html.parser")
        forms = []
        for form in soup.find_all("form"):
            f = {"action": form.get("action") or url, "method": (form.get("method") or "get").lower(), "inputs": []}
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if not name:
                    continue
                itype = inp.get("type", "text")
                value = inp.get("value", "") if inp.name == "input" else (inp.text or "")
                f["inputs"].append({"name": name, "type": itype, "value": value})
            forms.append(f)
        return forms

    def crawl(self, start: str, max_pages: int = None) -> List[str]:
        to_visit = deque([start])
        found = []
        limit = max_pages or self.max_pages
        while to_visit and len(found) < limit:
            url = to_visit.popleft()
            if url in self.visited:
                continue
            self.visited.add(url)
            print(f"[crawl] GET {url}")
            status, body, resp = self.fetch(url)
            if status == 0:
                continue
            found.append(url)
            links = self.extract_links(body)
            for l in links:
                if self.same_domain(l) and l not in self.visited:
                    to_visit.append(l)
            time.sleep(self.delay)
        return found

    def test_reflected_on_url(self, url: str) -> None:
        # Check query params
        parsed = urlparse.urlparse(url)
        qs = urlparse.parse_qs(parsed.query)
        if not qs:
            return
        for param in qs:
            original_values = qs[param]
            for payload in PAYLOADS:
                test_qs = qs.copy()
                test_qs[param] = [payload]
                new_query = urlparse.urlencode({k: v[0] for k, v in test_qs.items()})
                test_url = urlparse.urlunparse(parsed._replace(query=new_query))
                status, body, resp = self.fetch(test_url)
                if status == 0:
                    continue
                if self.is_payload_reflected(body, payload):
                    finding = {
                        "type": "reflected",
                        "url": test_url,
                        "param": param,
                        "payload": payload,
                        "status": status
                    }
                    print(f"[found] Reflected XSS: {param} @ {test_url}")
                    self.report["findings"].append(finding)
                    break

    def is_payload_reflected(self, body: str, payload: str) -> bool:
        # crude heuristic: payload appears verbatim unescaped
        if payload in body:
            return True
        # try patterns
        for pat in REFLECTION_PATTERNS:
            if pat.search(body):
                return True
        return False

    def test_reflected_in_forms(self, url: str, forms: List[Dict]):
        for form in forms:
            action = self.normalize(form["action"]) if form.get("action") else url
            method = form.get("method", "get").lower()
            for p in PAYLOADS:
                data = {}
                for inp in form.get("inputs", []):
                    # put payload into text-like inputs, leave others default
                    if inp["type"] in ["text", "search", "email", "textarea", "url", "tel"]:
                        data[inp["name"]] = p
                    elif inp["type"] in ["hidden"]:
                        data[inp["name"]] = inp.get("value", "")
                    else:
                        data[inp["name"]] = inp.get("value", "")
                print(f"[form] submitting to {action} method={method} payload={p[:30]}")
                status, body, resp = self.fetch(action, method=method.upper(), data=data if method == "post" else None, params=data if method == "get" else None)
                if status == 0:
                    continue
                if self.is_payload_reflected(body, p):
                    finding = {
                        "type": "reflected",
                        "url": action,
                        "form": form,
                        "payload": p,
                        "status": status
                    }
                    print(f"[found] Reflected XSS in form action={action}")
                    self.report["findings"].append(finding)
                    break

    def test_stored(self, url: str, forms: List[Dict], recheck_pages: List[str] = None):
        # Submit payloads to forms (POST) where possible, then recheck target pages for persistence
        for form in forms:
            action = self.normalize(form.get("action") or url)
            method = form.get("method", "get").lower()
            if method != "post":
                continue
            for p in PAYLOADS:
                data = {}
                for inp in form.get("inputs", []):
                    if inp["type"] in ["text", "search", "email", "textarea", "url", "tel"]:
                        data[inp["name"]] = p
                    elif inp["type"] == "hidden":
                        data[inp["name"]] = inp.get("value", "")
                    else:
                        data[inp["name"]] = inp.get("value", "")
                print(f"[stored] POST {action} -> payload {p[:30]}")
                status, body, resp = self.fetch(action, method="POST", data=data)
                time.sleep(self.delay)
                # Now recheck pages (either provided or the form action/page)
                pages_to_check = recheck_pages or [url, action]
                for page in pages_to_check:
                    status2, body2, resp2 = self.fetch(page)
                    if status2 == 0:
                        continue
                    if self.is_payload_reflected(body2, p):
                        finding = {
                            "type": "stored",
                            "url": page,
                            "origin_form_action": action,
                            "payload": p,
                            "status": status2
                        }
                        print(f"[found] Stored XSS visible on {page}")
                        self.report["findings"].append(finding)
                        break

    def scan(self, start: str, forms: bool = True, reflected: bool = True, stored: bool = True, crawl: bool = True):
        pages = [start]
        if crawl:
            pages = self.crawl(start)
        for p in pages:
            print(f"[scan] analyzing {p}")
            status, body, resp = self.fetch(p)
            if status == 0:
                continue
            if reflected:
                self.test_reflected_on_url(p)
            if forms:
                forms_found = self.extract_forms(body, p)
                if forms_found:
                    self.test_reflected_in_forms(p, forms_found)
                    if stored:
                        # recheck a small set of pages (simple heuristic) after submission
                        self.test_stored(p, forms_found, recheck_pages=[p])

    def save_report(self, path: str):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.report, f, indent=2, ensure_ascii=False)
        print(f"[report] saved to {path}")


def parse_args():
    parser = argparse.ArgumentParser(description="Lightweight Reflected & Stored XSS Scanner (educational)")
    parser.add_argument("--url", required=True, help="Target URL (include scheme http/https)")
    parser.add_argument("--max-pages", type=int, default=50, help="Max pages to crawl")
    parser.add_argument("--timeout", type=int, default=10, help="HTTP timeout")
    parser.add_argument("--delay", type=float, default=0.5, help="Delay between requests (s)")
    parser.add_argument("--no-crawl", action="store_true", help="Don't crawl; only analyze the provided URL")
    parser.add_argument("--no-forms", dest="forms", action="store_false", help="Don't analyze forms")
    parser.add_argument("--no-reflected", dest="reflected", action="store_false", help="Don't test reflected XSS")
    parser.add_argument("--no-stored", dest="stored", action="store_false", help="Don't test stored XSS")
    parser.add_argument("--output", default="xss_report.json", help="Output JSON file")
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT)
    return parser.parse_args()


def main():
    args = parse_args()
    headers = {"User-Agent": args.user_agent}
    s = Scanner(args.url, headers=headers, timeout=args.timeout, max_pages=args.max_pages, delay=args.delay)
    try:
        s.scan(args.url, forms=args.forms, reflected=args.reflected, stored=args.stored, crawl=not args.no_crawl)
    except KeyboardInterrupt:
        print("[!] Interrupted by user — saving partial report")
    s.save_report(args.output)


if __name__ == "__main__":
    main()
