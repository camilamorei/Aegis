import unittest
from threading import Barrier
from unittest.mock import patch

from aegis.dns.subdomain_enum import enumerate_subdomains


class TestSubdomainConcurrency(unittest.TestCase):

    @patch("aegis.dns.subdomain_enum.enumerate_single_subdomain")
    def test_subdomains_run_concurrently(self, mock_enumerate):
        barrier = Barrier(2)

        def fake_enumeration(domain, subdomain, timeout):
            barrier.wait(timeout=3)

            return {
                "subdomain": f"{subdomain}.{domain}",
                "ipv4": "192.0.2.1",
                "ipv6": "No IPv6",
            }

        mock_enumerate.side_effect = fake_enumeration

        results = enumerate_subdomains(
            "example.com",
            wordlist=["www", "api"],
            max_workers=2,
        )

        self.assertEqual(len(results), 2)
        self.assertEqual(
            results[0]["subdomain"],
            "www.example.com",
        )
        self.assertEqual(
            results[1]["subdomain"],
            "api.example.com",
        )

    def test_invalid_max_workers(self):
        for workers in [0, -1]:
            with (
                self.subTest(workers=workers),
                self.assertRaises(ValueError),
            ):
                enumerate_subdomains(
                    "example.com",
                    max_workers=workers,
                )


if __name__ == "__main__":
    unittest.main()

