
import unittest
from unittest.mock import MagicMock, patch

import dns.resolver

from aegis.dns.enumeration import RECORD_TYPES, enumerate_dns


class TestDNSEnumeration(unittest.TestCase):

    @patch("aegis.dns.enumeration.dns.resolver.Resolver")
    def test_enumerate_dns_records(self, resolver_mock):
        resolver = resolver_mock.return_value

        records = {
            "A": ["93.184.216.34"],
            "AAAA": ["2606:2800:220:1:248:1893:25c8:1946"],
            "MX": ["10 mail.example.com."],
            "NS": ["ns1.example.com."],
            "TXT": ['"v=spf1 -all"'],
            "CNAME": ["alias.example.com."],
        }

        def resolve_record(domain, record_type):
            answers = MagicMock()
            answers.__iter__.return_value = [
                MagicMock(to_text=lambda value=value: value)
                for value in records[record_type]
            ]
            return answers

        resolver.resolve.side_effect = resolve_record

        result = enumerate_dns("example.com")

        self.assertEqual(result["A"], records["A"])
        self.assertEqual(result["AAAA"], records["AAAA"])
        self.assertEqual(result["MX"], records["MX"])
        self.assertEqual(result["NS"], records["NS"])
        self.assertEqual(result["TXT"], records["TXT"])
        self.assertEqual(result["CNAME"], records["CNAME"])

        self.assertEqual(
            resolver.resolve.call_count,
            len(RECORD_TYPES)
        )

    @patch("aegis.dns.enumeration.dns.resolver.Resolver")
    def test_empty_dns_records(self, resolver_mock):
        resolver = resolver_mock.return_value

        resolver.resolve.side_effect = dns.resolver.NoAnswer

        result = enumerate_dns("example.com")

        for record_type in RECORD_TYPES:
            self.assertEqual(result[record_type], [])

    def test_empty_domain(self):
        with self.assertRaises(ValueError):
            enumerate_dns("")

    def test_whitespace_domain(self):
        with self.assertRaises(ValueError):
            enumerate_dns("   ")

    def test_invalid_timeout(self):
        with self.assertRaises(ValueError):
            enumerate_dns("example.com", timeout=0)


if __name__ == "__main__":
    unittest.main()

