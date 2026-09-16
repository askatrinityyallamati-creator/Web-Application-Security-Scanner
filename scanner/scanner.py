import requests
import getpass
import json
from datetime import datetime

SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "severity": "Medium",
        "description": "Helps prevent XSS and other code injection attacks",
        "recommendation": "Implement a restrictive Content-Security-Policy."
    },
    "X-Frame-Options": {
        "severity": "Medium",
        "description": "Helps prevent clickjacking attacks",
        "recommendation": "Set X-Frame-Options to DENY or SAMEORIGIN."
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "description": "Prevents MIME-type sniffing",
        "recommendation": "Set X-Content-Type-Options to nosniff."
    },
    "Strict-Transport-Security": {
        "severity": "Info",
        "description": "Enforces HTTPS connections",
        "recommendation": "Enable HSTS after HTTPS is properly configured."
    },
    "Referrer-Policy": {
        "severity": "Low",
        "description": "Controls referrer information sent by the browser",
        "recommendation": "Configure an appropriate Referrer-Policy."
    },
}


COMMON_PATHS = [
    "/dvwa/",
    "/phpMyAdmin/",
    "/phpinfo.php",
    "/tikiwiki/",
    "/test/",
    "/doc/",
    "/icons/",
]


FINDINGS = []


def add_finding(name, severity, component, evidence, recommendation):
    finding = {
        "name": name,
        "severity": severity,
        "component": component,
        "evidence": evidence,
        "recommendation": recommendation,
    }

    FINDINGS.append(finding)


def scan_target(url):
    print("=" * 60)
    print("WEB APPLICATION SECURITY SCANNER")
    print("=" * 60)

    print(f"\n[*] Target: {url}")
    print("[*] Sending HTTP request...")

    try:
        response = requests.get(url, timeout=5)

        print("\n[+] Target is reachable")
        print(f"[+] Status Code: {response.status_code}")
        print(f"[+] Server: {response.headers.get('Server', 'Not disclosed')}")
        print(f"[+] Content-Type: {response.headers.get('Content-Type', 'Not disclosed')}")
        print(f"[+] Response Size: {len(response.content)} bytes")

        analyze_security_headers(response)
        analyze_http_methods(url)
        discover_paths(url)

    except requests.exceptions.RequestException as error:
        print(f"\n[-] Unable to connect to target: {error}")


def analyze_security_headers(response):
    print("\n" + "-" * 60)
    print("SECURITY HEADER ANALYSIS")
    print("-" * 60)

    for header, details in SECURITY_HEADERS.items():

        if header in response.headers:
            print(f"[+] Present: {header}")

        else:
            print(f"[!] Missing: {header}")
            print(f"    {details['description']}")

            add_finding(
                name=f"Missing {header}",
                severity=details["severity"],
                component="HTTP Response Headers",
                evidence=f"{header} header was not present in the HTTP response.",
                recommendation=details["recommendation"]
            )


def analyze_http_methods(url):
    print("\n" + "-" * 60)
    print("HTTP METHODS ANALYSIS")
    print("-" * 60)

    print("[*] Sending OPTIONS request...")

    try:
        options_response = requests.options(url, timeout=5)
        allowed_methods = options_response.headers.get("Allow")

        if allowed_methods:
            print(f"[+] Advertised Methods: {allowed_methods}")
        else:
            print("[!] Server did not disclose allowed methods")

    except requests.exceptions.RequestException as error:
        print(f"[!] OPTIONS request failed: {error}")

    print("\n[*] Testing TRACE method...")

    try:
        trace_response = requests.request("TRACE", url, timeout=5)

        if trace_response.status_code < 400:
            print(
                f"[!] TRACE request accepted "
                f"(HTTP {trace_response.status_code})"
            )

            print(
                "    TRACE should normally be disabled "
                "unless specifically required."
            )

            add_finding(
                name="HTTP TRACE Enabled",
                severity="Medium",
                component="HTTP Methods",
                evidence=f"TRACE request accepted with HTTP {trace_response.status_code}.",
                recommendation="Disable the HTTP TRACE method unless it is explicitly required."
            )

        else:
            print(
                f"[+] TRACE request rejected "
                f"(HTTP {trace_response.status_code})"
            )

    except requests.exceptions.RequestException as error:
        print(f"[!] TRACE request failed: {error}")


def discover_paths(url):
    print("\n" + "-" * 60)
    print("COMMON PATH DISCOVERY")
    print("-" * 60)

    for path in COMMON_PATHS:
        target = url.rstrip("/") + path

        try:
            response = requests.get(
                target,
                timeout=5,
                allow_redirects=False
            )

            if response.status_code in [200, 204, 301, 302, 307, 308]:

                print(
                    f"[+] Found: {path} "
                    f"[HTTP {response.status_code}]"
                )

            else:

                print(
                    f"[-] Not found: {path} "
                    f"[HTTP {response.status_code}]"
                )

        except requests.exceptions.RequestException:

            print(f"[!] Error checking: {path}")


def verify_dvwa_session(base_url, session_id):

    print("\n" + "-" * 60)
    print("DVWA SESSION CHECK")
    print("-" * 60)

    endpoint = (
        base_url.rstrip("/")
        + "/dvwa/vulnerabilities/sqli/"
    )

    try:

        response = requests.get(
            endpoint,
            params={
                "id": "1",
                "Submit": "Submit"
            },
            cookies={
                "PHPSESSID": session_id
            },
            allow_redirects=False,
            timeout=5
        )

        print(f"[*] HTTP Status: {response.status_code}")

        if response.status_code == 302:

            location = response.headers.get("Location", "")

            print(f"[!] Redirected to: {location}")
            print("[!] Session may be invalid or expired.")

            return False

        if response.status_code == 200:

            if (
                "First name:" in response.text
                or "User ID" in response.text
            ):

                print(
                    "[+] DVWA session appears "
                    "to be authenticated"
                )

                return True

            print(
                "[!] SQL Injection page reached, "
                "but expected DVWA content was not found"
            )

            return False

        print(
            f"[!] Unexpected HTTP status: "
            f"{response.status_code}"
        )

        return False

    except requests.exceptions.RequestException as error:

        print(f"[!] DVWA session check failed: {error}")

        return False


def check_sqli(base_url, session_id):

    print("\n" + "-" * 60)
    print("SQL INJECTION CHECK")
    print("-" * 60)

    endpoint = (
        base_url.rstrip("/")
        + "/dvwa/vulnerabilities/sqli/"
    )

    baseline_params = {
        "id": "1",
        "Submit": "Submit"
    }

    test_params = {
        "id": "1' OR '1'='1",
        "Submit": "Submit"
    }

    try:

        print("[*] Sending baseline request...")

        baseline = requests.get(
            endpoint,
            params=baseline_params,
            cookies={"PHPSESSID": session_id},
            timeout=5
        )

        print(
            "[*] Sending controlled SQL injection test..."
        )

        test = requests.get(
            endpoint,
            params=test_params,
            cookies={"PHPSESSID": session_id},
            timeout=5
        )

        if (
            test.status_code == 200
            and len(test.text) != len(baseline.text)
        ):

            print("[!] Potential SQL Injection detected")
            print("    Parameter: id")
            print(
                "    Evidence: response changed "
                "after controlled SQLi test"
            )

            add_finding(
                name="Potential SQL Injection",
                severity="Critical",
                component="/dvwa/vulnerabilities/sqli/?id=",
                evidence=(
                    "The application's response changed "
                    "after a controlled SQL injection test."
                ),
                recommendation=(
                    "Use parameterized queries or prepared "
                    "statements and apply server-side input validation."
                )
            )

        else:

            print(
                "[+] No obvious SQL Injection "
                "indicator detected"
            )

    except requests.exceptions.RequestException as error:

        print(f"[!] SQLi check failed: {error}")


def check_xss(base_url, session_id):

    print("\n" + "-" * 60)
    print("REFLECTED XSS CHECK")
    print("-" * 60)

    endpoint = (
        base_url.rstrip("/")
        + "/dvwa/vulnerabilities/xss_r/"
    )

    marker = "XSS_TEST_TRINITY"

    params = {
        "name": marker
    }

    try:

        print("[*] Sending controlled XSS test...")

        response = requests.get(
            endpoint,
            params=params,
            cookies={"PHPSESSID": session_id},
            timeout=5
        )

        if marker in response.text:

            print(
                "[!] Potential Reflected XSS detected"
            )

            print("    Parameter: name")
            print(
                "    Evidence: test marker "
                "reflected in response"
            )

            add_finding(
                name="Potential Reflected XSS",
                severity="High",
                component="/dvwa/vulnerabilities/xss_r/?name=",
                evidence=(
                    "The controlled test marker was "
                    "reflected in the HTTP response."
                ),
                recommendation=(
                    "Apply context-aware output encoding, "
                    "validate input, and deploy an appropriate CSP."
                )
            )

        else:

            print(
                "[+] Test marker was not reflected"
            )

    except requests.exceptions.RequestException as error:

        print(f"[!] XSS check failed: {error}")

def generate_report(target):
    report_path = (
        "/home/kali/Web-Application-Security-Scanner/"
        "reports/scan_report.txt"
    )

    severity_order = [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Info"
    ]

    counts = {}

    for finding in FINDINGS:
        severity = finding["severity"]
        counts[severity] = counts.get(severity, 0) + 1

    with open(report_path, "w") as report:

        report.write("=" * 70 + "\n")
        report.write("WEB APPLICATION SECURITY SCAN REPORT\n")
        report.write("=" * 70 + "\n\n")

        report.write(f"Target: {target}\n")
        report.write(
            f"Scan Time: "
            f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        )

        report.write("\n" + "-" * 70 + "\n")
        report.write("SCAN SUMMARY\n")
        report.write("-" * 70 + "\n")

        for severity in severity_order:
            report.write(
                f"{severity:<10}: "
                f"{counts.get(severity, 0)}\n"
            )

        report.write(
            f"\nTotal Findings: {len(FINDINGS)}\n"
        )

        report.write("\n" + "-" * 70 + "\n")
        report.write("FINDINGS\n")
        report.write("-" * 70 + "\n")

        for number, finding in enumerate(
            FINDINGS,
            start=1
        ):

            report.write(
                f"\n[{number}] "
                f"[{finding['severity'].upper()}] "
                f"{finding['name']}\n"
            )

            report.write(
                f"Component: "
                f"{finding['component']}\n"
            )

            report.write(
                f"Evidence: "
                f"{finding['evidence']}\n"
            )

            report.write(
                f"Recommendation: "
                f"{finding['recommendation']}\n"
            )

    print("\n[+] Report generated successfully")
    print(f"[+] Report saved to: {report_path}")

def generate_json_report(target):
    report_path = (
        "/home/kali/Web-Application-Security-Scanner/"
        "reports/scan_report.json"
    )

    severity_order = [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Info"
    ]

    counts = {}

    for finding in FINDINGS:
        severity = finding["severity"]
        counts[severity] = counts.get(severity, 0) + 1

    report_data = {
        "target": target,
        "scan_time": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "summary": {
            severity: counts.get(severity, 0)
            for severity in severity_order
        },
        "total_findings": len(FINDINGS),
        "findings": FINDINGS
    }

    with open(report_path, "w") as report:
        json.dump(
            report_data,
            report,
            indent=4
        )

    print("[+] JSON report generated successfully")
    print(f"[+] JSON report saved to: {report_path}")

def print_summary():

    print("\n" + "=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)

    severity_order = [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Info"
    ]

    counts = {}

    for finding in FINDINGS:

        severity = finding["severity"]

        counts[severity] = (
            counts.get(severity, 0) + 1
        )

    for severity in severity_order:

        print(
            f"{severity:<9}: "
            f"{counts.get(severity, 0)}"
        )

    print(f"\nTotal Findings: {len(FINDINGS)}")

    if FINDINGS:

        print("\n" + "-" * 60)
        print("FINDINGS")
        print("-" * 60)

        for number, finding in enumerate(
            FINDINGS,
            start=1
        ):

            print(
                f"\n[{number}] "
                f"[{finding['severity'].upper()}] "
                f"{finding['name']}"
            )

            print(
                f"    Component: "
                f"{finding['component']}"
            )

            print(
                f"    Evidence: "
                f"{finding['evidence']}"
            )

            print(
                f"    Recommendation: "
                f"{finding['recommendation']}"
            )


if __name__ == "__main__":

    target = input(
        "Enter target URL: "
    ).strip()

    session_id = getpass.getpass(
        "Enter DVWA PHPSESSID: "
    ).strip()

    scan_target(target)

    if verify_dvwa_session(
        target,
        session_id
    ):

        check_sqli(
            target,
            session_id
        )

        check_xss(
            target,
            session_id
        )

    else:

        print(
            "\n[-] Stopping vulnerability checks."
        )

        print(
            "[!] Please obtain a fresh "
            "PHPSESSID from the logged-in DVWA session."
        )

    print_summary()
    generate_report(target)
    generate_json_report(target)
