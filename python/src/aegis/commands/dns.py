"""Command handlers for DNS and email security analysis."""

import sys


def run_dns(
    args,
    parser,
    *,
    enumerate_dns,
    start_command,
    finish_command,
    export_reports,
    table,
    terminal_status,
):
    """Execute DNS record enumeration."""
    start_command(
        "DNS Enumeration",
        "Domain",
        args.domain,
    )

    try:
        dns_results = enumerate_dns(args.domain)

        rows = [
            [record_type, record]
            for record_type, records in dns_results.items()
            for record in records
        ]

        if rows:
            table(
                ["RECORD TYPE", "VALUE"],
                rows,
            )
        else:
            terminal_status(
                "No DNS records found.",
                "warning",
            )

        total = len(rows)

        finish_command(
            f"{total} DNS record(s) found."
        )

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

    except RuntimeError as error:
        print(f"[AEGIS] {error}", file=sys.stderr)
        sys.exit(1)


def run_reverse(
    args,
    parser,
    *,
    reverse_lookup,
    start_command,
    finish_command,
    export_reports,
    table,
    terminal_status,
):
    """Execute reverse DNS lookup."""
    start_command(
        "Reverse DNS Lookup",
        "Target",
        args.target,
    )

    try:
        hostnames = reverse_lookup(args.target)

        if hostnames:
            table(
                ["HOSTNAME"],
                [
                    [hostname]
                    for hostname in hostnames
                ],
            )
        else:
            terminal_status(
                "No PTR records found.",
                "warning",
            )

        finish_command(
            f"{len(hostnames)} PTR record(s) found."
        )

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


def run_email(
    args,
    parser,
    *,
    analyze_email_security,
    start_command,
    finish_command,
    export_reports,
    table,
    field,
    terminal_status,
):
    """Execute email security analysis."""
    start_command(
        "Email Security Analysis",
        "Domain",
        args.domain,
    )

    try:
        results = analyze_email_security(args.domain)

        if results:
            table(
                ["RECORD", "STATUS", "DETAIL"],
                [
                    [
                        result["record"],
                        result["status"],
                        result["detail"],
                    ]
                    for result in results
                ],
            )

            for result in results:
                if result["value"]:
                    field(
                        f"{result['record']} VALUE",
                        result["value"][:200],
                    )
        else:
            terminal_status(
                "No email security records returned.",
                "warning",
            )

        finish_command(
            f"{len(results)} email security check(s) completed."
        )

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
