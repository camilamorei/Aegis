
import json
import tempfile
import unittest

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from aegis.main import main


class TestSubdomainCLI(unittest.TestCase):

    @patch("aegis.main.enumerate_subdomains")
    def test_subdomains_cli_exports_json(self, mock_enumerate):
        results = [
            {
                "subdomain": "www.example.com",
                "ipv4": "192.0.2.1",
                "ipv6": "No IPv6",
            }
        ]

        mock_enumerate.return_value = results

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "report.json"

            arguments = [
                "aegis",
                "subdomains",
                "--domain",
                "example.com",
                "--workers",
                "5",
                "--output",
                str(output),
            ]

            with patch("sys.argv", arguments):
                with redirect_stdout(StringIO()):
                    main()

            self.assertTrue(output.exists())

            with output.open(encoding="utf-8") as file:
                report = json.load(file)

            self.assertEqual(report["module"], "subdomains")
            self.assertEqual(report["target"], "example.com")
            self.assertEqual(report["total_results"], 1)
            self.assertEqual(report["results"], results)

            mock_enumerate.assert_called_once_with(
                "example.com",
                wordlist=None,
                max_workers=5,
            )

    @patch("aegis.main.export_json")
    @patch("aegis.main.enumerate_subdomains")
    def test_export_is_optional(self, mock_enumerate, mock_export):
        mock_enumerate.return_value = []

        arguments = [
            "aegis",
            "subdomains",
            "--domain",
            "example.com",
        ]

        with patch("sys.argv", arguments):
            with redirect_stdout(StringIO()):
                main()

        mock_export.assert_not_called()

    @patch("aegis.main.enumerate_subdomains")
    def test_custom_wordlist_and_workers(self, mock_enumerate):
        mock_enumerate.return_value = []

        arguments = [
            "aegis",
            "subdomains",
            "--domain",
            "example.com",
            "--wordlist",
            "examples/wordlists/basic.txt",
            "--workers",
            "20",
        ]

        with patch("sys.argv", arguments):
            with patch(
                "aegis.main.load_wordlist",
                return_value=["www", "api"],
            ) as mock_load:
                with redirect_stdout(StringIO()):
                    main()

        mock_load.assert_called_once_with(
            "examples/wordlists/basic.txt"
        )

        mock_enumerate.assert_called_once_with(
            "example.com",
            wordlist=["www", "api"],
            max_workers=20,
        )

    @patch("aegis.main.enumerate_subdomains")
    def test_subdomains_cli_exports_html(self, mock_enumerate):
        mock_enumerate.return_value = [
            {
                "subdomain": "www.example.com",
                "ipv4": "192.0.2.1",
                "ipv6": "No IPv6",
            }
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "subdomains.html"

            arguments = [
                "aegis",
                "subdomains",
                "--domain",
                "example.com",
                "--html",
                str(output),
            ]

            with patch("sys.argv", arguments):
                with redirect_stdout(StringIO()):
                    main()

            self.assertTrue(output.exists())

            report = output.read_text(encoding="utf-8")

            self.assertIn("SUBDOMAINS", report)
            self.assertIn("example.com", report)
            self.assertIn("www.example.com", report)


class TestDiscoverCLI(unittest.TestCase):

    @patch("aegis.main.discover_hosts")
    def test_discover_cli_exports_json(self, mock_discover):
        hosts = ["127.0.0.1", "192.0.2.10"]
        mock_discover.return_value = hosts

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "discovery.json"

            arguments = [
                "aegis",
                "discover",
                "--target",
                "192.0.2.0/24",
                "--output",
                str(output),
            ]

            with patch("sys.argv", arguments):
                with redirect_stdout(StringIO()):
                    main()

            self.assertTrue(output.exists())

            with output.open(encoding="utf-8") as file:
                report = json.load(file)

            self.assertEqual(report["module"], "discover")
            self.assertEqual(report["target"], "192.0.2.0/24")
            self.assertEqual(report["total_results"], 2)
            self.assertEqual(
                report["results"],
                [
                    {"host": "127.0.0.1", "state": "ONLINE"},
                    {"host": "192.0.2.10", "state": "ONLINE"},
                ],
            )

    @patch("aegis.main.discover_hosts")
    def test_discover_cli_exports_html(self, mock_discover):
        mock_discover.return_value = ["192.0.2.10"]

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "discovery.html"

            arguments = [
                "aegis",
                "discover",
                "--target",
                "192.0.2.0/24",
                "--html",
                str(output),
            ]

            with patch("sys.argv", arguments):
                with redirect_stdout(StringIO()):
                    main()

            self.assertTrue(output.exists())

            report = output.read_text(encoding="utf-8")

            self.assertIn("DISCOVER", report)
            self.assertIn("192.0.2.0/24", report)
            self.assertIn("192.0.2.10", report)


class TestScanCLI(unittest.TestCase):

    @patch("aegis.main.scan_ports")
    def test_scan_cli_exports_json(self, mock_scan):
        results = [
            {
                "port": 22,
                "state": "OPEN",
                "service": "SSH",
                "version": "OpenSSH",
                "banner": "SSH-2.0-OpenSSH",
            }
        ]

        mock_scan.return_value = results

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "scan.json"

            arguments = [
                "aegis",
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "1-100",
                "--output",
                str(output),
            ]

            with patch("sys.argv", arguments):
                with redirect_stdout(StringIO()):
                    main()

            self.assertTrue(output.exists())

            with output.open(encoding="utf-8") as file:
                report = json.load(file)

            self.assertEqual(report["module"], "scan")
            self.assertEqual(report["target"], "127.0.0.1")
            self.assertEqual(report["total_results"], 1)
            self.assertEqual(report["results"], results)

            mock_scan.assert_called_once_with(
                "127.0.0.1",
                1,
                100,
            )

    @patch("aegis.main.scan_ports")
    def test_scan_cli_exports_html(self, mock_scan):
        mock_scan.return_value = [
            {
                "port": 22,
                "state": "OPEN",
                "service": "SSH",
                "version": "OpenSSH",
                "banner": "SSH-2.0-OpenSSH",
            }
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "scan.html"

            arguments = [
                "aegis",
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "1-100",
                "--html",
                str(output),
            ]

            with patch("sys.argv", arguments):
                with redirect_stdout(StringIO()):
                    main()

            self.assertTrue(output.exists())

            report = output.read_text(encoding="utf-8")

            self.assertIn("SCAN", report)
            self.assertIn("127.0.0.1", report)
            self.assertIn("OpenSSH", report)


class TestDNSCLI(unittest.TestCase):

    @patch("aegis.main.enumerate_dns")
    def test_dns_cli_exports_json(self, mock_dns):
        mock_dns.return_value = {
            "A": ["192.0.2.1"],
            "AAAA": ["2001:db8::1"],
            "MX": [],
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "dns.json"

            arguments = [
                "aegis",
                "dns",
                "--domain",
                "example.com",
                "--output",
                str(output),
            ]

            with patch("sys.argv", arguments):
                with redirect_stdout(StringIO()):
                    main()

            self.assertTrue(output.exists())

            with output.open(encoding="utf-8") as file:
                report = json.load(file)

            self.assertEqual(report["module"], "dns")
            self.assertEqual(report["target"], "example.com")
            self.assertEqual(report["total_results"], 2)
            self.assertEqual(
                report["results"],
                [
                    {"record_type": "A", "value": "192.0.2.1"},
                    {"record_type": "AAAA", "value": "2001:db8::1"},
                ],
            )

    @patch("aegis.main.enumerate_dns")
    def test_dns_cli_exports_html(self, mock_dns):
        mock_dns.return_value = {
            "A": ["192.0.2.1"],
            "AAAA": ["2001:db8::1"],
            "MX": [],
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "dns.html"

            arguments = [
                "aegis",
                "dns",
                "--domain",
                "example.com",
                "--html",
                str(output),
            ]

            with patch("sys.argv", arguments):
                with redirect_stdout(StringIO()):
                    main()

            self.assertTrue(output.exists())

            report = output.read_text(encoding="utf-8")

            self.assertIn("DNS", report)
            self.assertIn("example.com", report)
            self.assertIn("192.0.2.1", report)


if __name__ == "__main__":
    unittest.main()

