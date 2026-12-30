"""Command handlers for host discovery and TCP scanning."""

import time
from collections import Counter


def run_discover(
    args,
    parser,
    *,
    discover_hosts,
    start_command,
    finish_command,
    export_reports,
    table,
    terminal_status,
):
    """Execute the host discovery command."""
    start_command(
        "Host Discovery",
        "Target",
        args.target,
    )

    try:
        hosts = discover_hosts(args.target)

        if hosts:
            table(
                ["HOST", "STATE"],
                [
                    [host, "ONLINE"]
                    for host in hosts
                ],
            )
        else:
            terminal_status(
                "No active hosts found.",
                "warning",
            )

        finish_command(
            f"{len(hosts)} active host(s) found."
        )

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


def run_scan(
    args,
    parser,
    *,
    parse_ports,
    scan_ports,
    export_reports,
    banner,
    section,
    field,
    table,
    terminal_status,
):
    """Execute the TCP port scanning command."""
    try:
        start, end = parse_ports(args.ports)

        banner()
        section("TCP Scanner")
        field("Target", args.target)
        field("Ports", f"{start}-{end}")

        start_time = time.perf_counter()

        results = scan_ports(
            args.target,
            start,
            end,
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
            table(
                ["PORT", "STATE", "SERVICE", "VERSION", "BANNER"],
                [
                    [
                        f"{result['port']}/tcp",
                        result["state"],
                        result["service"],
                        result["version"],
                        result["banner"],
                    ]
                    for result in shown
                ],
            )

            for result in shown:
                if result.get("certificate"):
                    field(
                        f"TLS {result['port']}",
                        result["certificate"],
                    )
        else:
            terminal_status(
                "No ports to display.",
                "warning",
            )

        states = Counter(result["state"] for result in results)

        section("Scan Summary")
        terminal_status(
            f"{states['OPEN']} open, "
            f"{states['CLOSED']} closed, "
            f"{states['FILTERED']} filtered, "
            f"{states['ERROR']} error(s).",
            "success",
        )

        if len(shown) < len(results):
            terminal_status(
                "Use --all to list closed and filtered ports.",
                "info",
            )

        terminal_status(
            f"Scan completed in {elapsed:.2f} seconds.",
            "info",
        )

        export_reports(
            args,
            "scan",
            args.target,
            results,
        )

    except ValueError as error:
        parser.error(str(error))
