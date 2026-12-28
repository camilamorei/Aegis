
import dns.resolver
import dns.exception


RECORD_TYPES = [
    "A",
    "AAAA",
    "MX",
    "NS",
    "TXT",
    "CNAME",
]


def enumerate_dns(
    domain: str,
    timeout: float = 2.0
) -> dict[str, list[str]]:

    if not domain or not domain.strip():
        raise ValueError("Domain cannot be empty.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    domain = domain.strip().rstrip(".")

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    results = {}

    for record_type in RECORD_TYPES:
        records = []

        try:
            answers = resolver.resolve(
                domain,
                record_type
            )

            for answer in answers:
                records.append(answer.to_text())

        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.resolver.LifetimeTimeout,
            dns.exception.DNSException,
            OSError,
        ):
            pass

        results[record_type] = records

    return results

