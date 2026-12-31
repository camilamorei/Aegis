import dns.exception
import dns.resolver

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
    """
    Return the records of a domain, grouped by record type.

    Records that were retrieved are kept when other queries fail. Raises
    RuntimeError when nothing was retrieved and at least one query failed,
    so a network problem never looks like "no records".
    """
    if not domain or not domain.strip():
        raise ValueError("Domain cannot be empty.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    domain = domain.strip().rstrip(".")

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    results = {}
    failed_types = []
    last_error = None

    for record_type in RECORD_TYPES:
        records = []

        try:
            answers = resolver.resolve(
                domain,
                record_type
            )

            for answer in answers:
                records.append(answer.to_text())

        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            pass

        except (dns.exception.DNSException, OSError) as error:
            failed_types.append(record_type)
            last_error = error

        results[record_type] = records

    if failed_types and not any(results.values()):
        raise RuntimeError(
            f"DNS lookup for {domain} failed "
            f"({', '.join(failed_types)}): {last_error}"
        ) from last_error

    return results
