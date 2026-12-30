import unittest

from unittest.mock import patch

from aegis.recon import normalize_target, run_recon


class TestNormalizeTarget(unittest.TestCase):

    def test_normalizes_domain(self):
        domain, url = normalize_target("Example.COM")

        self.assertEqual(domain, "example.com")
        self.assertEqual(url, "https://example.com/")

    def test_accepts_https_url(self):
        domain, url = normalize_target("https://example.com")

        self.assertEqual(domain, "example.com")
        self.assertEqual(url, "https://example.com/")

    def test_accepts_http_url(self):
        domain, url = normalize_target("http://example.com")

        self.assertEqual(domain, "example.com")
        self.assertEqual(url, "http://example.com/")

    def test_rejects_empty_target(self):
        with self.assertRaisesRegex(ValueError, "Target cannot be empty"):
            normalize_target("")

    def test_rejects_unsupported_scheme(self):
        with self.assertRaisesRegex(ValueError, "HTTP or HTTPS"):
            normalize_target("ftp://example.com")

    def test_rejects_url_path(self):
        with self.assertRaisesRegex(ValueError, "without a path"):
            normalize_target("https://example.com/admin")

    def test_rejects_custom_port(self):
        with self.assertRaisesRegex(ValueError, "Custom ports"):
            normalize_target("https://example.com:8443")


class TestRunRecon(unittest.TestCase):

    @patch("aegis.recon.analyze_email_security")
    @patch("aegis.recon.analyze_tls")
    @patch("aegis.recon.analyze_http")
    @patch("aegis.recon.enumerate_subdomains")
    @patch("aegis.recon.enumerate_dns")
    def test_runs_all_modules(
        self,
        mock_dns,
        mock_subdomains,
        mock_http,
        mock_tls,
        mock_email,
    ):
        mock_dns.return_value = {
            "A": ["192.0.2.10"],
            "MX": [],
        }

        mock_subdomains.return_value = [
            {
                "subdomain": "www.example.com",
                "ipv4": "192.0.2.10",
                "ipv6": "No IPv6",
            }
        ]

        mock_http.return_value = [
            {
                "header": "Strict-Transport-Security",
                "status": "PRESENT",
                "value": "max-age=31536000",
            }
        ]

        mock_tls.return_value = [
            {
                "field": "Protocol",
                "value": "TLSv1.3",
            }
        ]

        mock_email.return_value = [
            {
                "record": "SPF",
                "status": "OK",
                "value": "v=spf1 -all",
                "detail": "Valid SPF policy.",
            }
        ]

        results = run_recon("example.com")

        modules = {result["module"] for result in results}

        self.assertEqual(
            modules,
            {"dns", "subdomains", "http", "tls", "email"},
        )

        self.assertTrue(
            all(result["status"] == "SUCCESS" for result in results)
        )

        self.assertTrue(
            all(result["target"] == "example.com" for result in results)
        )

        mock_dns.assert_called_once_with("example.com")
        mock_subdomains.assert_called_once_with(
            "example.com",
            wordlist=None,
            max_workers=10,
        )
        mock_http.assert_called_once_with("https://example.com/")
        mock_tls.assert_called_once_with("example.com")
        mock_email.assert_called_once_with("example.com")

    @patch(
        "aegis.recon.analyze_email_security",
        side_effect=RuntimeError("Email DNS failure"),
    )
    @patch("aegis.recon.analyze_tls", return_value=[])
    @patch("aegis.recon.analyze_http", return_value=[])
    @patch("aegis.recon.enumerate_subdomains", return_value=[])
    @patch("aegis.recon.enumerate_dns", return_value={"A": []})
    def test_continues_when_a_module_fails(
        self,
        mock_dns,
        mock_subdomains,
        mock_http,
        mock_tls,
        mock_email,
    ):
        results = run_recon("example.com")

        email_results = [
            result for result in results
            if result["module"] == "email"
        ]

        self.assertEqual(len(email_results), 1)
        self.assertEqual(email_results[0]["status"], "ERROR")
        self.assertIn("Email DNS failure", email_results[0]["error"])

        for mock in (
            mock_dns,
            mock_subdomains,
            mock_http,
            mock_tls,
            mock_email,
        ):
            mock.assert_called_once()

    def test_rejects_invalid_worker_count(self):
        with self.assertRaisesRegex(ValueError, "Workers must be between"):
            run_recon("example.com", max_workers=0)


if __name__ == "__main__":
    unittest.main()
