# Python-Based Web Application Security Scanner

A lightweight **passive HTTP security scanner** built with Python and Requests. It inspects HTTP responses, identifies selected security configuration issues, and generates structured JSON reports.

Designed for cybersecurity learning and authorized security assessments in controlled environments.

> **Scope:** This scanner checks HTTP security headers, server banner disclosure, selected cookie attributes, and possible directory listing indicators. It does not perform SQL injection, XSS, or active exploitation testing.

## Features

- Sends HTTP GET requests and follows redirects.
- Records HTTP status, final URL, server header, content type, and response size.
- Checks for five missing security headers:
  - Content-Security-Policy
  - X-Content-Type-Options
  - X-Frame-Options
  - Referrer-Policy
  - Permissions-Policy
- Reviews visible cookie attributes: HttpOnly, Secure (for HTTPS), and SameSite.
- Detects common directory-index page markers.
- Generates structured JSON security reports.
- Includes automated unit tests using Python's unittest framework.

## Technology Stack

- Python
- Requests
- JSON
- Regular Expressions
- unittest
- Windows / Linux / Kali Linux

## Project Structure

```text
Web-Application-Security-Scanner/
├── scanner/
│   └── scanner.py
├── reports/
│   ├── .gitkeep
│   └── sample_report.json
├── screenshots/
│   └── .gitkeep
├── tests/
│   └── test_scanner.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

Python 3.10 or later is recommended.

```bash
git clone YOUR_REPOSITORY_URL
cd Web-Application-Security-Scanner

python -m venv .venv
```

Activate the virtual environment.

**Windows PowerShell:**

```powershell
.venv\Scripts\Activate.ps1
```

**Linux / Kali Linux:**

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

Run a scan against an authorized HTTP target:

```bash
python scanner/scanner.py http://127.0.0.1:8080
```

Specify a custom JSON report location:

```bash
python scanner/scanner.py http://127.0.0.1:8080 -o reports/local_scan.json
```

Set a custom request timeout:

```bash
python scanner/scanner.py http://127.0.0.1:8080 --timeout 10
```

The default report location is:

```text
reports/scan_report.json
```

## Testing

Run the automated test suite:

```bash
python -m unittest discover -s tests -v
```

The current test suite contains six tests:

| Test | Purpose |
|---|---|
| Invalid URL validation | Checks rejection of incomplete URLs |
| Missing headers | Checks missing security-header detection |
| Server banner | Checks server disclosure detection |
| Cookie attributes | Checks missing cookie security attributes over HTTPS |
| Directory listing | Checks common directory-index markers |
| Report structure | Checks expected JSON report fields |

**Latest test result: 6/6 tests passed.**

## Lab Validation

The scanner was tested against a Metasploitable2 virtual machine in a controlled local lab.

Observed results:

- HTTP response: 200 OK
- Server: Apache/2.2.8 (Ubuntu) DAV/2
- Findings: 6 informational observations
- Five missing security headers
- One server banner disclosure observation
- JSON report generated successfully

The findings were treated as configuration observations requiring manual validation, not as confirmed exploitable vulnerabilities.

## Understanding the Results

Each finding contains:

- Type
- Title
- Severity
- Evidence
- Recommendation

Severity labels are triage indicators, not CVSS scores. Missing headers and server banner disclosure do not automatically establish exploitability.

## Limitations

- Passive HTTP response analysis only.
- No SQL injection or XSS payload testing.
- No authentication or authorization testing.
- Directory listing detection is heuristic.
- Multiple Set-Cookie headers may require more comprehensive parsing.
- Findings require manual verification.

## Future Improvements

- More comprehensive multi-cookie parsing.
- HTML report generation.
- Additional passive HTTP security checks.
- Improved test coverage and error handling.

## Disclaimer

This project is intended for educational purposes and authorized security testing only. Always obtain permission before assessing a system.