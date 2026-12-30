import json
from urllib.parse import urlsplit

from aegis.dns.email_security import analyze_email_security
from aegis.dns.enumeration import enumerate_dns
from aegis.dns.subdomain_enum import enumerate_subdomains
from aegis.services.http_headers import analyze_http
from aegis.services.tls_analyzer import analyze_tls


def normalize_target(target: str) -> tuple[str, str]:
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Target cannot be empty.")

    value = target.strip()

    if "://" not in value:
        value = f"https://{value}"

    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError(f"Invalid target: {error}") from error

    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Target must use HTTP or HTTPS.")

    if not hostname or parsed.username or parsed.password:
        raise ValueError("Invalid target hostname.")

    if port is not None:
        raise ValueError("Custom ports are not supported by recon.")

    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("Provide a domain or URL without a path or query.")

    hostname = hostname.rstrip(".").lower()

    if not hostname or any(character.isspace() for character in hostname):
        raise ValueError("Invalid target hostname.")

    url = f"{parsed.scheme}://{hostname}/"

    return hostname, url


def run_recon(
    target: str,
    wordlist: list[str] | None = None,
    max_workers: int = 10,
) -> list[dict]:
    domain, url = normalize_target(target)

    if not 1 <= max_workers <= 200:
        raise ValueError("Workers must be between 1 and 200.")

    results = []

    def add_result(
        module: str,
        status: str,
        details: str = "",
        error: str = "",
    ):
        results.append({
            "module": module,
            "status": status,
            "target": domain,
            "details": details,
            "error": error,
        })

    def execute_stage(module: str, operation):
        try:
            stage_results = operation()

            if not stage_results:
                if module == "dns":
                    details = (
                        "No records returned. The DNS module does not "
                        "distinguish empty answers from resolver failures."
                    )
                else:
                    details = "No results returned."

                add_result(module, "SUCCESS", details)
                return

            for item in stage_results:
                add_result(
                    module,
                    "SUCCESS",
                    json.dumps(item, ensure_ascii=False, default=str),
                )

        # Each reconnaissance stage is isolated so failures do not
        # prevent the remaining modules from executing.
        except Exception as error:  # noqa: BLE001
            add_result(
                module,
                "ERROR",
                error=str(error),
            )

    execute_stage(
        "dns",
        lambda: [
            {
                "record_type": record_type,
                "value": record,
            }
            for record_type, records in enumerate_dns(domain).items()
            for record in records
        ],
    )

    execute_stage(
        "subdomains",
        lambda: enumerate_subdomains(
            domain,
            wordlist=wordlist,
            max_workers=max_workers,
        ),
    )

    execute_stage(
        "http",
        lambda: analyze_http(url),
    )

    execute_stage(
        "tls",
        lambda: analyze_tls(domain),
    )

    execute_stage(
        "email",
        lambda: analyze_email_security(domain),
    )

    return results
