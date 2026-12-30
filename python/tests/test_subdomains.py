import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import dns.resolver

from aegis.dns.subdomain_enum import (
    DEFAULT_WORDLIST,
    enumerate_subdomains,
    load_wordlist,
)


class TestSubdomainEnumeration(unittest.TestCase):

    @patch("aegis.dns.subdomain_enum.dns.resolver.Resolver")
    def test_enumerate_subdomains(self, resolver_mock):
        resolver = resolver_mock.return_value

        records = {
            ("www.example.com", "A"): ["93.184.216.34"],
            ("www.example.com", "AAAA"): [
                "2606:2800:220:1:248:1893:25c8:1946"
            ],
            ("api.example.com", "A"): ["192.0.2.10"],
            ("api.example.com", "AAAA"): [],
        }

        def resolve_record(hostname, record_type):
            if (hostname, record_type) not in records:
                raise dns.resolver.NXDOMAIN

            addresses = records[(hostname, record_type)]

            if not addresses:
                raise dns.resolver.NoAnswer

            answers = MagicMock()
            answers.__iter__.return_value = [
                MagicMock(to_text=lambda value=value: value)
                for value in addresses
            ]

            return answers

        resolver.resolve.side_effect = resolve_record

        result = enumerate_subdomains(
            "example.com",
            wordlist=["www", "api", "admin"]
        )

        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["subdomain"], "www.example.com")
        self.assertEqual(result[0]["ipv4"], "93.184.216.34")
        self.assertEqual(
            result[0]["ipv6"],
            "2606:2800:220:1:248:1893:25c8:1946"
        )

        self.assertEqual(result[1]["subdomain"], "api.example.com")
        self.assertEqual(result[1]["ipv4"], "192.0.2.10")
        self.assertEqual(result[1]["ipv6"], "No IPv6")

    @patch("aegis.dns.subdomain_enum.dns.resolver.Resolver")
    def test_ipv6_only_subdomain(self, resolver_mock):
        resolver = resolver_mock.return_value

        def resolve_record(hostname, record_type):
            if record_type == "AAAA":
                answers = MagicMock()
                answers.__iter__.return_value = [
                    MagicMock(to_text=lambda: "2001:db8::1")
                ]
                return answers

            raise dns.resolver.NoAnswer

        resolver.resolve.side_effect = resolve_record

        result = enumerate_subdomains(
            "example.com",
            wordlist=["ipv6"]
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ipv4"], "No IPv4")
        self.assertEqual(result[0]["ipv6"], "2001:db8::1")

    @patch("aegis.dns.subdomain_enum.dns.resolver.Resolver")
    def test_empty_results(self, resolver_mock):
        resolver = resolver_mock.return_value
        resolver.resolve.side_effect = dns.resolver.NXDOMAIN

        result = enumerate_subdomains(
            "example.com",
            wordlist=["www", "api"]
        )

        self.assertEqual(result, [])

    def test_empty_domain(self):
        with self.assertRaises(ValueError):
            enumerate_subdomains("")

    def test_whitespace_domain(self):
        with self.assertRaises(ValueError):
            enumerate_subdomains("   ")

    def test_invalid_timeout(self):
        with self.assertRaises(ValueError):
            enumerate_subdomains("example.com", timeout=0)

    def test_zero_workers(self):
        with self.assertRaises(ValueError):
            enumerate_subdomains(
                "example.com",
                max_workers=0
            )

    def test_negative_workers(self):
        with self.assertRaises(ValueError):
            enumerate_subdomains(
                "example.com",
                max_workers=-1
            )

    @patch("aegis.dns.subdomain_enum.dns.resolver.Resolver")
    def test_default_wordlist(self, resolver_mock):
        resolver = resolver_mock.return_value
        resolver.resolve.side_effect = dns.resolver.NXDOMAIN

        enumerate_subdomains("example.com")

        self.assertEqual(
            resolver.resolve.call_count,
            len(DEFAULT_WORDLIST) * 2
        )


class TestWordlistLoading(unittest.TestCase):

    def test_load_wordlist(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "wordlist.txt"

            filepath.write_text(
                "www\napi\nadmin\n",
                encoding="utf-8"
            )

            result = load_wordlist(str(filepath))

            self.assertEqual(
                result,
                ["www", "api", "admin"]
            )

    def test_normalize_wordlist(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "wordlist.txt"

            filepath.write_text(
                "WWW\n api \n\nADMIN\nwww\n",
                encoding="utf-8"
            )

            result = load_wordlist(str(filepath))

            self.assertEqual(
                result,
                ["www", "api", "admin"]
            )

    def test_missing_wordlist(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "missing.txt"

            with self.assertRaises(ValueError):
                load_wordlist(str(filepath))

    def test_empty_wordlist(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "empty.txt"
            filepath.write_text("", encoding="utf-8")

            with self.assertRaises(ValueError):
                load_wordlist(str(filepath))

    def test_wordlist_path_is_directory(self):
        with (
            tempfile.TemporaryDirectory() as temp_dir,
            self.assertRaises(ValueError),
        ):
            load_wordlist(temp_dir)


if __name__ == "__main__":
    unittest.main()

