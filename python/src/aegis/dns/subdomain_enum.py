
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import dns.resolver
import dns.exception


DEFAULT_WORDLIST = [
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


def load_wordlist(filepath: str) -> list[str]:
    path = Path(filepath)

    if not path.exists():
        raise ValueError(f"Wordlist file not found: {filepath}")

    if not path.is_file():
        raise ValueError(f"Wordlist path is not a file: {filepath}")

    try:
        with path.open("r", encoding="utf-8") as file:
            words = [
                line.strip().lower()
                for line in file
                if line.strip()
            ]

    except (OSError, UnicodeError) as error:
        raise ValueError(f"Unable to read wordlist: {error}") from error

    if not words:
        raise ValueError("Wordlist file is empty.")

    return list(dict.fromkeys(words))


def resolve_addresses(
    resolver,
    hostname: str,
    record_type: str,
) -> list[str]:

    try:
        answers = resolver.resolve(hostname, record_type)

        return [
            answer.to_text()
            for answer in answers
        ]

    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.resolver.LifetimeTimeout,
        dns.exception.DNSException,
        OSError,
    ):
        return []


def enumerate_single_subdomain(
    domain: str,
    subdomain: str,
    timeout: float,
) -> dict[str, str] | None:

    hostname = f"{subdomain}.{domain}"

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    ipv4 = resolve_addresses(
        resolver,
        hostname,
        "A",
    )

    ipv6 = resolve_addresses(
        resolver,
        hostname,
        "AAAA",
    )

    if not ipv4 and not ipv6:
        return None

    return {
        "subdomain": hostname,
        "ipv4": ", ".join(ipv4) if ipv4 else "No IPv4",
        "ipv6": ", ".join(ipv6) if ipv6 else "No IPv6",
    }


def enumerate_subdomains(
    domain: str,
    wordlist: list[str] | None = None,
    timeout: float = 2.0,
    max_workers: int = 10,
) -> list[dict[str, str]]:

    if not domain or not domain.strip():
        raise ValueError("Domain cannot be empty.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    if max_workers <= 0:
        raise ValueError("Max workers must be greater than zero.")

    domain = domain.strip().rstrip(".")

    if wordlist is None:
        wordlist = DEFAULT_WORDLIST

    subdomains = [
        subdomain.strip().lower()
        for subdomain in wordlist
        if subdomain.strip()
    ]

    results = [None] * len(subdomains)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:

        futures = {
            executor.submit(
                enumerate_single_subdomain,
                domain,
                subdomain,
                timeout,
            ): index
            for index, subdomain in enumerate(subdomains)
        }

        for future in as_completed(futures):
            index = futures[future]
            results[index] = future.result()

    return [
        result
        for result in results
        if result is not None
    ]

