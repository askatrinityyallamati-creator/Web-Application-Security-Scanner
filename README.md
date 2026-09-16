# Web Application Security Scanner

A Python-based Web Application Security Scanner designed to identify common web security weaknesses through automated HTTP analysis and controlled vulnerability testing.

## Project Overview

This project automates several basic web application security assessment tasks, including HTTP response analysis, security-header checking, endpoint discovery, HTTP method testing, and controlled SQL Injection and Reflected XSS checks.

The scanner generates structured security reports in both **TXT** and **JSON** formats.

> **Ethical Use:** This tool was developed and tested in an isolated, authorized cybersecurity lab using a local Metasploitable 2 target. It should only be used against systems for which you have explicit authorization.

## Features

- HTTP target reachability testing
- Server and technology fingerprinting
- HTTP response analysis
- Security header analysis
- HTTP method analysis
- HTTP TRACE detection
- Common endpoint discovery
- Authenticated DVWA testing
- Controlled SQL Injection detection
- Controlled Reflected XSS detection
- Risk/severity classification
- Evidence-based findings
- TXT report generation
- JSON report generation

## Security Checks

The scanner currently checks for:

### Security Headers

- Content-Security-Policy
- X-Frame-Options
- X-Content-Type-Options
- Strict-Transport-Security
- Referrer-Policy

### HTTP Methods

- OPTIONS
- TRACE

### Common Endpoints

- `/dvwa/`
- `/phpMyAdmin/`
- `/phpinfo.php`
- `/tikiwiki/`
- `/test/`
- `/doc/`
- `/icons/`

### Vulnerability Checks

- Potential SQL Injection
- Potential Reflected Cross-Site Scripting (XSS)

## Technology Stack

- Python 3
- Requests
- JSON
- HTTP/HTTPS
- Kali Linux
- Metasploitable 2
- DVWA
- VirtualBox

## Project Structure

```text
Web-Application-Security-Scanner/
├── .gitignore
├── README.md
├── scanner/
│   └── scanner.py
├── reports/
│   ├── scan_report.txt
│   └── scan_report.json
└── screenshots/
