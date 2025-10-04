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
