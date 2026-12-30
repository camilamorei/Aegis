import argparse
import sys
import time

from collections import Counter

from aegis.discovery.host_discovery import discover_hosts
from aegis.services.http_headers import analyze_http
from aegis.services.tls_analyzer import analyze_tls
from aegis.scanner.tcp_scanner import scan_ports
from aegis.dns.enumeration import enumerate_dns
from aegis.dns.reverse import reverse_lookup
from aegis.dns.email_security import analyze_email_security
from aegis.dns.subdomain_enum import (
    enumerate_subdomains,
    load_wordlist,
)
from aegis.recon import run_recon
from aegis.reports.json_report import export_json
from aegis.reports.html_report import export_html


def positive_integer(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "Workers must be an integer."
        )

    if number <= 0:
        raise argparse.ArgumentTypeError(
            "Workers must be greater than zero."
        )

    return number


def parse_ports(value):
    """Accept a single port (22) or a range (1-1000)."""
    try:
        numbers = [int(part) for part in value.split("-")]
    except ValueError:
        numbers = []

    if len(numbers) == 1:
        return numbers[0], numbers[0]

    if len(numbers) == 2:
        return numbers[0], numbers[1]

    raise ValueError(
        f"Invalid ports '{value}'. Use PORT or START-END."
    )


def add_output_arguments(command_parser):
    command_parser.add_argument(
        "--output",
        help="Export results to a JSON file"
    )

    command_parser.add_argument(
        "--html",
        help="Export results to an HTML file"
    )


def export_reports(args, module, target, results):
    if args.output:
        output_path = export_json(
            module=module,
            target=target,
            results=results,
            output=args.output,
        )

        print(f"[AEGIS] JSON report saved: {output_path}")

    if args.html:
        html_path = export_html(
            module=module,
            target=target,
            results=results,
            output=args.html,
        )

        print(f"[AEGIS] HTML report saved: {html_path}")


def main():
    # A Windows console or pipe may not encode every character of a banner.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Advanced Network Reconnaissance Framework",
        epilog="Aegis - Network Reconnaissance Framework"
    )

    parser.add_argument(
        "--version",
        action="version",
        version="Aegis 0.2.0"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        help="Available commands"
    )

    discover_parser = subparsers.add_parser(
        "discover",
        help="Discover active hosts"
    )

    discover_parser.add_argument(
        "--target",
        required=True,
        help="Target network or IP address"
    )

    add_output_arguments(discover_parser)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan TCP ports"
    )

    scan_parser.add_argument(
        "--target",
        required=True,
        help="Target IPv4 address"
    )

    scan_parser.add_argument(
        "--ports",
        default="1-1000",
        help="Port or range: 22 or 1-1000 (default: 1-1000)"
    )

    scan_parser.add_argument(
        "--all",
        action="store_true",
        help="Also list closed and filtered ports"
    )

    add_output_arguments(scan_parser)

    dns_parser = subparsers.add_parser(
        "dns",
        help="Perform DNS enumeration"
    )

    dns_parser.add_argument(
        "--domain",
        required=True,
        help="Target domain"
    )

    add_output_arguments(dns_parser)

    reverse_parser = subparsers.add_parser(
        "reverse",
        help="Look up the hostnames of an IP address"
    )

    reverse_parser.add_argument(
        "--target",
        required=True,
        help="Target IPv4 or IPv6 address"
    )

    add_output_arguments(reverse_parser)

    http_parser = subparsers.add_parser(
        "http",
        help="Analyze HTTP security headers"
    )

    http_parser.add_argument(
        "--url",
        required=True,
        help="Target URL (http:// or https://)"
    )

    add_output_arguments(http_parser)

    tls_parser = subparsers.add_parser(
        "tls",
        help="Analyze TLS and the server certificate"
    )

    tls_parser.add_argument(
        "--target",
        required=True,
        help="Target hostname or IP address"
    )

    tls_parser.add_argument(
        "--port",
        type=int,
        default=443,
        help="TLS port (default: 443)"
    )

    add_output_arguments(tls_parser)

    email_parser = subparsers.add_parser(
        "email",
        help="Check SPF and DMARC records"
    )

    email_parser.add_argument(
        "--domain",
        required=True,
        help="Target domain"
    )

    add_output_arguments(email_parser)

    subparsers.add_parser(
        "tui",
        help="Open the terminal dashboard"
    )

    subdomains_parser = subparsers.add_parser(
        "subdomains",
        help="Discover DNS subdomains"
    )

    subdomains_parser.add_argument(
        "--domain",
        required=True,
        help="Target domain"
    )

    subdomains_parser.add_argument(
        "--wordlist",
        help="Path to a custom subdomain wordlist"
    )

    subdomains_parser.add_argument(
        "--workers",
        type=positive_integer,
        default=10,
        help="Number of concurrent workers (default: 10)"
    )

    add_output_arguments(subdomains_parser)

    recon_parser = subparsers.add_parser(
        "recon",
        help="Run combined domain reconnaissance"
    )

    recon_parser.add_argument(
        "--target",
        required=True,
        help="Target domain or HTTP/HTTPS URL"
    )

    recon_parser.add_argument(
        "--wordlist",
        help="Path to a custom subdomain wordlist"
    )

    recon_parser.add_argument(
        "--workers",
        type=positive_integer,
        default=10,
        help="Number of concurrent workers (default: 10)"
    )

    add_output_arguments(recon_parser)

    args = parser.parse_args()

    if args.command == "discover":
        print(f"\n[AEGIS] Discovering hosts: {args.target}\n")

        try:
            hosts = discover_hosts(args.target)

            for host in hosts:
                print(f"[+] {host} - ONLINE")

            print(f"\n[AEGIS] {len(hosts)} active host(s) found.")

            results = [
                {"host": host, "state": "ONLINE"}
                for host in hosts
            ]

            export_reports(
                args,
                "discover",
                args.target,
                results,
            )

        except ValueError as error:
            parser.error(str(error))

    elif args.command == "scan":
        try:
            start, end = parse_ports(args.ports)

            print("\n[AEGIS] TCP Port Scanner")
            print(f"Target: {args.target}")
            print(f"Ports: {start}-{end}\n")

            start_time = time.perf_counter()

            results = scan_ports(
                args.target,
                start,
                end
            )

            elapsed = time.perf_counter() - start_time

            # A single port is always listed, whatever its state.
            shown = [
                result for result in results
                if args.all
                or len(results) == 1
                or result["state"] in {"OPEN", "ERROR"}
            ]

            if shown:
                print(
                    f"{'PORT':<12}"
                    f"{'STATE':<10}"
                    f"{'SERVICE':<12}"
                    f"{'VERSION':<35}"
                    f"BANNER"
                )

                for result in shown:
                    print(
                        f"{result['port']}/tcp".ljust(12)
                        + f"{result['state']:<10}"
                        + f"{result['service']:<12}"
                        + f"{result['version']:<35}"
                        + result["banner"]
                    )

                    if result.get("certificate"):
                        print(f"{'':<12}TLS: {result['certificate']}")

            states = Counter(result["state"] for result in results)

            print(
                f"\n[AEGIS] {states['OPEN']} open, "
                f"{states['CLOSED']} closed, "
                f"{states['FILTERED']} filtered, "
                f"{states['ERROR']} error(s)."
            )

            if len(shown) < len(results):
                print("[AEGIS] Use --all to list closed and filtered ports.")
            print(f"[AEGIS] Scan completed in {elapsed:.2f} seconds.")

            export_reports(
                args,
                "scan",
                args.target,
                results,
            )

        except ValueError as error:
            parser.error(str(error))

    elif args.command == "dns":
        print("\n[AEGIS] DNS Enumeration")
        print(f"Target: {args.domain}\n")

        try:
            dns_results = enumerate_dns(args.domain)

            for record_type, records in dns_results.items():
                print(f"\n[{record_type}]")

                if records:
                    for record in records:
                        print(f"  {record}")
                else:
                    print("  No records found.")

            total = sum(
                len(records)
                for records in dns_results.values()
            )

            print(f"\n[AEGIS] {total} DNS record(s) found.")

            results = [
                {
                    "record_type": record_type,
                    "value": record,
                }
                for record_type, records in dns_results.items()
                for record in records
            ]

            export_reports(
                args,
                "dns",
                args.domain,
                results,
            )

        except ValueError as error:
            parser.error(str(error))

    elif args.command == "reverse":
        print("\n[AEGIS] Reverse DNS Lookup")
        print(f"Target: {args.target}\n")

        try:
            hostnames = reverse_lookup(args.target)

            for hostname in hostnames:
                print(f"[+] {hostname}")

            print(f"\n[AEGIS] {len(hostnames)} PTR record(s) found.")

            results = [
                {"ip": args.target, "hostname": hostname}
                for hostname in hostnames
            ]

            export_reports(
                args,
                "reverse",
                args.target,
                results,
            )

        except ValueError as error:
            parser.error(str(error))

        except RuntimeError as error:
            print(f"[AEGIS] {error}", file=sys.stderr)
            sys.exit(1)

    elif args.command == "http":
        print("\n[AEGIS] HTTP Header Analysis")
        print(f"Target: {args.url}\n")

        try:
            results = analyze_http(args.url)

            print(f"{'HEADER':<28}{'STATUS':<10}VALUE")

            for result in results:
                print(
                    f"{result['header']:<28}"
                    f"{result['status']:<10}"
                    f"{result['value'][:100]}"
                )

            missing = sum(
                result["status"] == "MISSING" for result in results
            )

            print(f"\n[AEGIS] {missing} security header(s) missing.")

            export_reports(
                args,
                "http",
                args.url,
                results,
            )

        except ValueError as error:
            parser.error(str(error))

        except RuntimeError as error:
            print(f"[AEGIS] {error}", file=sys.stderr)
            sys.exit(1)

    elif args.command == "tls":
        print("\n[AEGIS] TLS Analysis")
        print(f"Target: {args.target}:{args.port}\n")

        try:
            results = analyze_tls(args.target, args.port)

            for result in results:
                print(f"{result['field']:<12}{result['value'][:200]}")

            export_reports(
                args,
                "tls",
                args.target,
                results,
            )

        except ValueError as error:
            parser.error(str(error))

        except RuntimeError as error:
            print(f"[AEGIS] {error}", file=sys.stderr)
            sys.exit(1)

    elif args.command == "email":
        print("\n[AEGIS] Email Security (SPF, DMARC)")
        print(f"Target: {args.domain}\n")

        try:
            results = analyze_email_security(args.domain)

            for result in results:
                print(f"{result['record']:<8}{result['status']}")
                print(f"{'':<8}{result['detail']}")

                if result["value"]:
                    print(f"{'':<8}{result['value'][:200]}")

            export_reports(
                args,
                "email",
                args.domain,
                results,
            )

        except ValueError as error:
            parser.error(str(error))

        except RuntimeError as error:
            print(f"[AEGIS] {error}", file=sys.stderr)
            sys.exit(1)

    elif args.command == "tui":
        # Imported here so the other commands do not load Textual.
        from aegis.tui import AegisApp

        AegisApp().run()

    elif args.command == "subdomains":
        print("\n[AEGIS] Subdomain Enumeration")
        print(f"Target: {args.domain}")
        print(f"Workers: {args.workers}\n")

        try:
            wordlist = (
                load_wordlist(args.wordlist)
                if args.wordlist
                else None
            )

            start_time = time.perf_counter()

            results = enumerate_subdomains(
                args.domain,
                wordlist=wordlist,
                max_workers=args.workers,
            )

            elapsed = time.perf_counter() - start_time

            if results:
                print(
                    f"{'SUBDOMAIN':<30}"
                    f"{'IPV4':<35}"
                    f"IPV6"
                )

                for result in results:
                    print(
                        f"{result['subdomain']:<30}"
                        f"{result['ipv4']:<35}"
                        f"{result['ipv6']}"
                    )
            else:
                print("No subdomains found.")

            print(
                f"\n[AEGIS] {len(results)} subdomain(s) found."
            )

            print(
                f"[AEGIS] Enumeration completed in {elapsed:.2f} seconds."
            )

            export_reports(
                args,
                "subdomains",
                args.domain,
                results,
            )

        except ValueError as error:
            parser.error(str(error))

    elif args.command == "recon":
        print("\n[AEGIS] Domain Reconnaissance")
        print(f"Target: {args.target}")
        print(f"Workers: {args.workers}\n")

        try:
            wordlist = (
                load_wordlist(args.wordlist)
                if args.wordlist
                else None
            )

            start_time = time.perf_counter()

            results = run_recon(
                args.target,
                wordlist=wordlist,
                max_workers=args.workers,
            )

            elapsed = time.perf_counter() - start_time

            print(
                f"{'MODULE':<15}"
                f"{'STATUS':<12}"
                f"DETAILS"
            )

            for result in results:
                module = result["module"]
                status = result["status"]
                details = result["details"]
                error = result["error"]

                print(
                    f"{module:<15}"
                    f"{status:<12}"
                    f"{details or error}"
                )

            states = Counter(
                result["status"]
                for result in results
            )

            print(
                f"\n[AEGIS] Recon completed: "
                f"{states['SUCCESS']} successful result(s), "
                f"{states['ERROR']} error(s)."
            )

            print(
                f"[AEGIS] Recon completed in {elapsed:.2f} seconds."
            )

            export_reports(
                args,
                "recon",
                args.target,
                results,
            )

            if states["ERROR"]:
                sys.exit(1)

        except ValueError as error:
            parser.error(str(error))

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
