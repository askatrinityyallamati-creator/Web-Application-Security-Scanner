
import unittest
import requests

from scanner.scanner import inspect_response, validate_url


def make_response(url="http://localhost/", headers=None, body="<html><body>test</body></html>"):
    response = requests.Response()
    response.status_code = 200
    response.url = url
    response.headers = headers or {}
    response._content = body.encode("utf-8")
    return response


class ScannerTests(unittest.TestCase):

    def test_rejects_invalid_url(self):
        with self.assertRaises(ValueError):
            validate_url("example.com")

    def test_flags_missing_headers(self):
        response = make_response(
            headers={"Content-Type": "text/html"}
        )
        result = inspect_response("http://localhost/", response)

        titles = [f["title"] for f in result["findings"]]

        self.assertIn("Missing Content-Security-Policy", titles)
        self.assertEqual(result["http"]["status_code"], 200)

    def test_detects_server_banner(self):
        response = make_response(
            headers={"Server": "Apache/2.2.8"}
        )
        result = inspect_response("http://localhost/", response)

        titles = [f["title"] for f in result["findings"]]

        self.assertIn("Server banner disclosed", titles)

    def test_detects_missing_cookie_attributes_on_https(self):
        response = make_response(
            url="https://localhost/",
            headers={"Set-Cookie": "sessionid=abc123"}
        )
        result = inspect_response("https://localhost/", response)

        cookie_findings = [
            f for f in result["findings"]
            if f["type"] == "cookie_attribute_review"
        ]

        self.assertEqual(len(cookie_findings), 1)
        self.assertIn("HttpOnly", cookie_findings[0]["evidence"])
        self.assertIn("Secure", cookie_findings[0]["evidence"])
        self.assertIn("SameSite", cookie_findings[0]["evidence"])

    def test_detects_possible_directory_listing(self):
        response = make_response(
            body="<html><title>Index of /</title></html>"
        )
        result = inspect_response("http://localhost/", response)

        titles = [f["title"] for f in result["findings"]]

        self.assertIn("Possible directory listing page", titles)

    def test_report_contains_expected_structure(self):
        response = make_response()
        result = inspect_response("http://localhost/", response)

        self.assertIn("target", result)
        self.assertIn("http", result)
        self.assertIn("findings", result)
        self.assertIn("limitations", result)
        self.assertEqual(result["findings_count"], len(result["findings"]))


if __name__ == "__main__":
    unittest.main()
