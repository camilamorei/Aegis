import argparse

from aegis import __version__


def positive_integer(value: str) -> int:
    """Validate that a value is a positive integer."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "Workers must be an integer."
        ) from None

    if number <= 0:
        raise argparse.ArgumentTypeError(
            "Workers must be greater than zero."
        )

    return number


def parse_ports(value: str) -> tuple[int, int]:
    """Parse and validate a port number or port range."""
    error_message = (
        f"Invalid ports '{value}'. Use PORT or START-END."
    )

    parts = value.split("-")

    if len(parts) == 1:
        start = end = parts[0]
    elif len(parts) == 2:
        start, end = parts
    else:
        raise ValueError(error_message)

    if not start.isdigit() or not end.isdigit():
        raise ValueError(error_message)

    start_port = int(start)
    end_port = int(end)

    if not (1 <= start_port <= 65535):
        raise ValueError(error_message)

    if not (1 <= end_port <= 65535):
        raise ValueError(error_message)

    if start_port > end_port:
        raise ValueError(error_message)

    return start_port, end_port


def add_output_arguments(parser: argparse.ArgumentParser) -> None:
    """Add report export arguments to a command parser."""
    parser.add_argument(
        "--output",
        help="Export results to a JSON file",
    )
    parser.add_argument(
        "--html",
        help="Export results to an HTML file",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build and return the Aegis command-line parser."""
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Advanced Network Reconnaissance Framework",
        epilog="Aegis - Network Reconnaissance Framework",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"Aegis {__version__}",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        help="Available commands",
    )

    # Host discovery
    discover_parser = subparsers.add_parser(
        "discover",
        help="Discover active hosts",
    )
    discover_parser.add_argument(
        "--target",
        required=True,
        help="Target network or IP address",
    )
    add_output_arguments(discover_parser)

    # TCP port scanning
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan TCP ports",
    )
    scan_parser.add_argument(
        "--target",
        required=True,
        help="Target IPv4 address",
    )
    scan_parser.add_argument(
        "--ports",
        default="1-1000",
        help="Port or range: 22 or 1-1000 (default: 1-1000)",
    )
    scan_parser.add_argument(
        "--all",
        action="store_true",
        help=(
            "Scan all TCP ports (1-65535) and display "
            "only open and filtered ports"
        ),
    )
    add_output_arguments(scan_parser)

    # DNS enumeration
    dns_parser = subparsers.add_parser(
        "dns",
        help="Perform DNS enumeration",
    )
    dns_parser.add_argument(
        "--domain",
        required=True,
        help="Target domain",
    )
    add_output_arguments(dns_parser)

    # Reverse DNS lookup
    reverse_parser = subparsers.add_parser(
        "reverse",
        help="Look up the hostnames of an IP address",
    )
    reverse_parser.add_argument(
        "--target",
        required=True,
        help="Target IPv4 or IPv6 address",
    )
    add_output_arguments(reverse_parser)

    # HTTP analysis
    http_parser = subparsers.add_parser(
        "http",
        help="Analyze HTTP security headers",
    )
    http_parser.add_argument(
        "--url",
        required=True,
        help="Target URL (http:// or https://)",
    )
    add_output_arguments(http_parser)

    # TLS analysis
    tls_parser = subparsers.add_parser(
        "tls",
        help="Analyze TLS and the server certificate",
    )
    tls_parser.add_argument(
        "--target",
        required=True,
        help="Target hostname or IP address",
    )
    tls_parser.add_argument(
        "--port",
        type=int,
        default=443,
        help="TLS port (default: 443)",
    )
    add_output_arguments(tls_parser)

    # Email security analysis
    email_parser = subparsers.add_parser(
        "email",
        help="Check SPF and DMARC records",
    )
    email_parser.add_argument(
        "--domain",
        required=True,
        help="Target domain",
    )
    add_output_arguments(email_parser)

    # Subdomain enumeration
    subdomains_parser = subparsers.add_parser(
        "subdomains",
        help="Discover DNS subdomains",
    )
    subdomains_parser.add_argument(
        "--domain",
        required=True,
        help="Target domain",
    )
    subdomains_parser.add_argument(
        "--wordlist",
        help="Path to a custom subdomain wordlist",
    )
    subdomains_parser.add_argument(
        "--workers",
        type=positive_integer,
        default=10,
        help="Number of concurrent workers (default: 10)",
    )
    add_output_arguments(subdomains_parser)

    # Full reconnaissance
    recon_parser = subparsers.add_parser(
        "recon",
        help="Run combined domain reconnaissance",
    )
    recon_parser.add_argument(
        "--target",
        required=True,
        help="Target domain or HTTP/HTTPS URL",
    )
    recon_parser.add_argument(
        "--wordlist",
        help="Path to a custom subdomain wordlist",
    )
    recon_parser.add_argument(
        "--workers",
        type=positive_integer,
        default=10,
        help="Number of concurrent workers (default: 10)",
    )
    add_output_arguments(recon_parser)

    return parser
