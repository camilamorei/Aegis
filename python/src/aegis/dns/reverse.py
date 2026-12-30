import ipaddress

import dns.exception
import dns.resolver


def reverse_lookup(
    address: str,
    timeout: float = 2.0
) -> list[str]:
    """
    Return the PTR names of an IP address, or an empty list if it has none.

    Raises ValueError for invalid arguments and RuntimeError when the lookup
    itself fails, so a network problem never looks like "no records".
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise ValueError(f"Invalid IP address '{address}'.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    try:
        answers = resolver.resolve_address(str(ip))

    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []

    except (dns.exception.DNSException, OSError) as error:
        raise RuntimeError(f"Reverse lookup failed: {error}") from error

    return sorted(answer.to_text().rstrip(".") for answer in answers)
