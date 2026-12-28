
import time

from aegis.dns.subdomain_enum import enumerate_subdomains


DOMAIN = "example.com"

WORDLIST = [
    "www",
    "mail",
    "ftp",
    "api",
    "dev",
    "test",
    "admin",
    "blog",
    "webmail",
    "staging",
    "app",
    "portal",
    "vpn",
    "remote",
    "ns1",
    "ns2",
]

WORKER_COUNTS = [1, 5, 10, 20]


def benchmark():
    print("[AEGIS] Subdomain Enumeration Benchmark")
    print(f"Target: {DOMAIN}")
    print(f"Wordlist size: {len(WORDLIST)}")
    print()

    for workers in WORKER_COUNTS:
        start = time.perf_counter()

        results = enumerate_subdomains(
            DOMAIN,
            wordlist=WORDLIST,
            max_workers=workers,
        )

        elapsed = time.perf_counter() - start

        print(f"Workers: {workers}")
        print(f"Time: {elapsed:.4f} seconds")
        print(f"Found: {len(results)} subdomains")
        print("-" * 35)


if __name__ == "__main__":
    benchmark()

