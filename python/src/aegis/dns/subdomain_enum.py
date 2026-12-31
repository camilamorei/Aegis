from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import dns.exception
import dns.name
import dns.resolver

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

MAX_WORKERS = 200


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
    """
    Return the addresses of a hostname, or an empty list if it has none.

    Raises RuntimeError when the query itself fails.
    """
    try:
        answers = resolver.resolve(hostname, record_type)

        return [
            answer.to_text()
            for answer in answers
        ]

    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        # A candidate that is not a valid DNS name cannot exist.
        dns.name.EmptyLabel,
        dns.name.LabelTooLong,
        dns.name.NameTooLong,
    ):
        return []

    except (dns.exception.DNSException, OSError) as error:
        raise RuntimeError(
            f"DNS query for {hostname} failed: {error}"
        ) from error


def enumerate_single_subdomain(
    domain: str,
    subdomain: str,
    timeout: float,
) -> dict[str, str] | None:

    hostname = f"{subdomain}.{domain}"

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    addresses = {"A": [], "AAAA": []}
    failure = None

    for record_type in addresses:
        try:
            addresses[record_type] = resolve_addresses(
                resolver,
                hostname,
                record_type,
            )
        except RuntimeError as error:
            failure = error

    ipv4 = addresses["A"]
    ipv6 = addresses["AAAA"]

    if not ipv4 and not ipv6:
        if failure:
            raise failure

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
    """
    Return the subdomains from the wordlist that resolve to an address.

    Subdomains that were found are kept when other lookups fail. Raises
    RuntimeError when nothing was found and at least one lookup failed.
    """
    if not domain or not domain.strip():
        raise ValueError("Domain cannot be empty.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    if not 1 <= max_workers <= MAX_WORKERS:
        raise ValueError(f"Workers must be between 1 and {MAX_WORKERS}.")

    domain = domain.strip().rstrip(".")

    if wordlist is None:
        wordlist = DEFAULT_WORDLIST

    subdomains = [
        subdomain.strip().lower()
        for subdomain in wordlist
        if subdomain.strip()
    ]

    results = [None] * len(subdomains)
    failures = []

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

            try:
                results[index] = future.result()
            except RuntimeError as error:
                failures.append(error)

    found = [
        result
        for result in results
        if result is not None
    ]

    if failures and not found:
        raise RuntimeError(
            f"{len(failures)} of {len(subdomains)} subdomain lookups failed "
            f"and none were found. First error: {failures[0]}"
        ) from failures[0]

    return found
