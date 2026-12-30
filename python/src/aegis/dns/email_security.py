import re

import dns.exception
import dns.resolver

from aegis.services.http_headers import clean


def query_txt(resolver, name: str) -> list[str] | None:
    """
    Return the TXT records of a name, or None if the name does not exist.

    Raises RuntimeError when the query itself fails, so a network problem
    never looks like a missing record.
    """
    try:
        answers = resolver.resolve(name, "TXT")

    except dns.resolver.NXDOMAIN:
        return None

    except dns.resolver.NoAnswer:
        return []

    except (dns.exception.DNSException, OSError) as error:
        raise RuntimeError(f"DNS query for {name} failed: {error}") from error

    # A long TXT record is split into several strings; join them.
    return [
        b"".join(answer.strings).decode("utf-8", errors="replace")
        for answer in answers
    ]


def assess_spf(records: list[str]) -> tuple[str, str, str]:
    """Return (status, value, detail) for the SPF records of a domain."""
    found = [
        record for record in records
        if re.match(r"v=spf1(\s|$)", record, re.IGNORECASE)
    ]

    if not found:
        return "MISSING", "", "No SPF record."

    if len(found) > 1:
        return (
            "INVALID",
            " | ".join(found),
            "More than one SPF record; receivers treat this as an error.",
        )

    record = found[0]
    terms = record.lower().split()[1:]

    for term in terms:
        if term in ("-all", "~all", "?all", "+all", "all"):
            status, detail = {
                "-all": ("OK", "Other senders fail (-all)."),
                "~all": ("OK", "Other senders soft-fail (~all)."),
                "?all": ("WEAK", "Neutral about other senders (?all)."),
            }.get(term, ("WEAK", "Any server may send (+all)."))

            return status, record, detail

    if any(term.startswith("redirect=") for term in terms):
        return "INFO", record, "Policy is defined by the redirect target."

    return "WEAK", record, "No 'all' term; other senders are neutral."


def assess_dmarc(records: list[str]) -> tuple[str, str, str]:
    """Return (status, value, detail) for the records at _dmarc.<domain>."""
    found = [
        record for record in records
        if re.match(r"v\s*=\s*DMARC1\s*(;|$)", record)
    ]

    if not found:
        return (
            "MISSING",
            "",
            "No DMARC record here (a parent domain's policy may apply).",
        )

    if len(found) > 1:
        return (
            "INVALID",
            " | ".join(found),
            "More than one DMARC record; receivers ignore them.",
        )

    record = found[0]
    tags = {}

    for part in record.split(";"):
        key, separator, value = part.partition("=")

        if separator:
            tags[key.strip().lower()] = value.strip().lower()

    policy = tags.get("p")

    if policy not in ("none", "quarantine", "reject"):
        return "INVALID", record, "Missing or unknown policy (p=)."

    if policy == "none":
        return "WEAK", record, "Monitoring only: failures are not blocked."

    percent = tags.get("pct", "100")

    if percent != "100":
        return "WEAK", record, f"p={policy} applies to only {percent}%."

    return "OK", record, f"Failures are handled with p={policy}."


def analyze_email_security(
    domain: str,
    timeout: float = 10.0
) -> list[dict]:
    """Check the SPF and DMARC records of a domain."""
    domain = domain.strip().rstrip(".").lower()

    if not domain or re.search(r"[\s/@:]", domain):
        raise ValueError("Enter a domain name, such as example.com.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    # Leave room for a second attempt inside the total lifetime.
    resolver.timeout = timeout / 2

    spf_records = query_txt(resolver, domain)

    if spf_records is None:
        raise RuntimeError(f"Domain '{domain}' does not exist.")

    dmarc_records = query_txt(resolver, f"_dmarc.{domain}") or []

    return [
        {
            "record": name,
            "status": status,
            "value": clean(value),
            "detail": clean(detail),
        }
        for name, (status, value, detail) in (
            ("SPF", assess_spf(spf_records)),
            ("DMARC", assess_dmarc(dmarc_records)),
        )
    ]
