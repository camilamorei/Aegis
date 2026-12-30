"""Aegis application entry point and command dispatcher."""

import sys

from aegis.cli import build_parser, parse_ports
from aegis.commands.common import (
    finish_command,
    start_command,
)
from aegis.commands.discovery import (
    run_discover,
    run_scan,
)
from aegis.commands.dns import (
    run_dns,
    run_email,
    run_reverse,
)
from aegis.commands.reconnaissance import (
    run_reconnaissance,
    run_subdomains,
)
from aegis.commands.web import (
    run_http,
    run_tls,
)
from aegis.discovery.host_discovery import discover_hosts
from aegis.dns.email_security import analyze_email_security
from aegis.dns.enumeration import enumerate_dns
from aegis.dns.reverse import reverse_lookup
from aegis.dns.subdomain_enum import (
    enumerate_subdomains,
    load_wordlist,
)
from aegis.presentation.terminal import (
    banner,
    field,
    section,
    table,
)
from aegis.presentation.terminal import status as terminal_status
from aegis.recon import run_recon
from aegis.reports.html_report import export_html
from aegis.reports.json_report import export_json
from aegis.scanner.tcp_scanner import scan_ports
from aegis.services.http_headers import analyze_http
from aegis.services.tls_analyzer import analyze_tls


def export_reports(args, module, target, results):
    """Export results and report successful file creation."""
    if args.output:
        output_path = export_json(
            module=module,
            target=target,
            results=results,
            output=args.output,
        )

        terminal_status(
            f"JSON report saved: {output_path}",
            "success",
        )

    if args.html:
        html_path = export_html(
            module=module,
            target=target,
            results=results,
            output=args.html,
        )

        terminal_status(
            f"HTML report saved: {html_path}",
            "success",
        )


def main():
    """Initialize the CLI and dispatch the selected command."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    parser = build_parser()
    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        return

    if args.command == "discover":
        run_discover(
            args,
            parser,
            discover_hosts=discover_hosts,
            start_command=start_command,
            finish_command=finish_command,
            export_reports=export_reports,
            table=table,
            terminal_status=terminal_status,
        )

    elif args.command == "scan":
        run_scan(
            args,
            parser,
            parse_ports=parse_ports,
            scan_ports=scan_ports,
            export_reports=export_reports,
            banner=banner,
            section=section,
            field=field,
            table=table,
            terminal_status=terminal_status,
        )

    elif args.command == "dns":
        run_dns(
            args,
            parser,
            enumerate_dns=enumerate_dns,
            start_command=start_command,
            finish_command=finish_command,
            export_reports=export_reports,
            table=table,
            terminal_status=terminal_status,
        )

    elif args.command == "reverse":
        run_reverse(
            args,
            parser,
            reverse_lookup=reverse_lookup,
            start_command=start_command,
            finish_command=finish_command,
            export_reports=export_reports,
            table=table,
            terminal_status=terminal_status,
        )

    elif args.command == "http":
        run_http(
            args,
            parser,
            analyze_http=analyze_http,
            start_command=start_command,
            finish_command=finish_command,
            export_reports=export_reports,
            table=table,
            terminal_status=terminal_status,
        )

    elif args.command == "tls":
        run_tls(
            args,
            parser,
            analyze_tls=analyze_tls,
            start_command=start_command,
            finish_command=finish_command,
            export_reports=export_reports,
            table=table,
            terminal_status=terminal_status,
        )

    elif args.command == "email":
        run_email(
            args,
            parser,
            analyze_email_security=analyze_email_security,
            start_command=start_command,
            finish_command=finish_command,
            export_reports=export_reports,
            table=table,
            field=field,
            terminal_status=terminal_status,
        )

    elif args.command == "subdomains":
        run_subdomains(
            args,
            parser,
            load_wordlist=load_wordlist,
            enumerate_subdomains=enumerate_subdomains,
            start_command=start_command,
            finish_command=finish_command,
            export_reports=export_reports,
            table=table,
            terminal_status=terminal_status,
        )

    elif args.command == "recon":
        run_reconnaissance(
            args,
            parser,
            load_wordlist=load_wordlist,
            run_recon=run_recon,
            start_command=start_command,
            export_reports=export_reports,
            table=table,
            section=section,
            terminal_status=terminal_status,
        )


if __name__ == "__main__":
    main()
