#!/usr/bin/env python3
"""Passive HTTP security checks for systems you own or are authorized to assess."""
from __future__ import annotations
import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
import requests

SECURITY_HEADERS = {
    "Content-Security-Policy": "Helps restrict the sources from which a page can load content.",
    "X-Content-Type-Options": "Helps prevent MIME-type sniffing; commonly set to nosniff.",
    "X-Frame-Options": "Legacy framing protection; CSP frame-ancestors is the modern control.",
    "Referrer-Policy": "Controls how much referrer information browsers send.",
    "Permissions-Policy": "Restricts use of selected browser features.",
}
DIRECTORY_LISTING_MARKERS = ("<title>Index of /", "<h1>Index of /", "Directory listing for /")


def validate_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Enter a complete http:// or https:// URL")
    return url


def inspect_response(url: str, response: requests.Response) -> dict:
    findings = []
    headers = response.headers
    for header, impact in SECURITY_HEADERS.items():
        if not headers.get(header):
            findings.append({
                "type": "missing_security_header",
                "title": f"Missing {header}",
                "severity": "Informational",
                "evidence": f"The HTTP response did not include {header}.",
                "recommendation": f"Review and configure {header}. {impact}",
            })

    server = headers.get("Server")
    if server:
        findings.append({
            "type": "server_banner_disclosure",
            "title": "Server banner disclosed",
            "severity": "Informational",
            "evidence": f"Server response header: {server}",
            "recommendation": "Consider minimizing unnecessary server/version disclosure; this alone does not prove a vulnerability.",
        })

    set_cookie = headers.get("Set-Cookie", "")
    if set_cookie:
        cookie_flags = []
        if not re.search(r"(?:^|;\s*)HttpOnly(?:;|$)", set_cookie, re.I): cookie_flags.append("HttpOnly")
        if not re.search(r"(?:^|;\s*)Secure(?:;|$)", set_cookie, re.I) and urlparse(url).scheme == "https": cookie_flags.append("Secure")
        if not re.search(r"(?:^|;\s*)SameSite=", set_cookie, re.I): cookie_flags.append("SameSite")
        if cookie_flags:
            findings.append({
                "type": "cookie_attribute_review",
                "title": "Cookie security attributes require review",
                "severity": "Low",
                "evidence": "Set-Cookie response lacks: " + ", ".join(cookie_flags),
                "recommendation": "Set appropriate HttpOnly, Secure (for HTTPS), and SameSite attributes after reviewing application requirements.",
            })

    body_start = response.text[:10000].lower()
    if any(marker.lower() in body_start for marker in DIRECTORY_LISTING_MARKERS):
        findings.append({
            "type": "possible_directory_listing",
            "title": "Possible directory listing page",
            "severity": "Low",
            "evidence": "The response body contains a common directory-index marker.",
            "recommendation": "Verify manually and disable directory indexing where it is not required.",
        })

    return {
        "target": url,
        "scanned_at_utc": datetime.now(timezone.utc).isoformat(),
        "http": {
            "status_code": response.status_code,
            "final_url": response.url,
            "server": headers.get("Server", "Not disclosed"),
            "content_type": headers.get("Content-Type", "Not disclosed"),
            "response_size_bytes": len(response.content),
        },
        "checks_performed": ["missing_security_headers", "server_banner_disclosure", "cookie_attribute_review", "possible_directory_listing"],
        "findings_count": len(findings),
        "findings": findings,
        "limitations": [
            "Passive HTTP response checks only; no SQL injection or XSS payloads are sent.",
            "Missing headers and banner disclosure are observations, not proof of exploitability.",
            "Directory listing detection is heuristic and requires manual verification.",
        ],
    }


def scan_target(url: str, timeout: int = 8) -> dict:
    validate_url(url)
    response = requests.get(url, timeout=timeout, allow_redirects=True, headers={"User-Agent": "Trinity-WebSecurityScanner/1.0"})
    return inspect_response(url, response)


def main() -> int:
    parser = argparse.ArgumentParser(description="Passive HTTP security-header and response scanner")
    parser.add_argument("url", help="Authorized target URL, e.g. http://127.0.0.1:8080")
    parser.add_argument("-o", "--output", default="reports/scan_report.json", help="JSON report path")
    parser.add_argument("--timeout", type=int, default=8, help="Request timeout in seconds")
    args = parser.parse_args()
    try:
        report = scan_target(args.url, args.timeout)
    except (ValueError, requests.RequestException) as exc:
        parser.error(str(exc))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("=" * 64)
    print("PASSIVE WEB APPLICATION SECURITY SCAN")
    print("=" * 64)
    print(f"Target: {report['target']}")
    print(f"HTTP status: {report['http']['status_code']}")
    print(f"Findings: {report['findings_count']}")
    for item in report['findings']:
        print(f"[-] [{item['severity']}] {item['title']}")
    print(f"\nJSON report saved to: {output}")
    print("Note: findings require manual validation; this tool does not test SQLi or XSS.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
